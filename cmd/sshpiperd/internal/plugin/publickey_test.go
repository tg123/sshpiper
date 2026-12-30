package plugin

import (
	"context"
	"errors"
	"testing"

	"github.com/tg123/sshpiper/libplugin"
	"google.golang.org/grpc"
)

type publicKeyClient struct {
	libplugin.SshPiperPluginClient
	callbacks     []string
	policy        *libplugin.Upstream
	policyErr     error
	verified      *libplugin.Upstream
	verifiedErr   error
	verifiedCalls int
}

func (c *publicKeyClient) ListCallbacks(context.Context, *libplugin.ListCallbackRequest, ...grpc.CallOption) (*libplugin.ListCallbackResponse, error) {
	return &libplugin.ListCallbackResponse{Callbacks: c.callbacks}, nil
}

func (c *publicKeyClient) PublicKeyAuth(context.Context, *libplugin.PublicKeyAuthRequest, ...grpc.CallOption) (*libplugin.PublicKeyAuthResponse, error) {
	return &libplugin.PublicKeyAuthResponse{Upstream: c.policy}, c.policyErr
}

func (c *publicKeyClient) PublicKeyAuthVerified(context.Context, *libplugin.PublicKeyAuthRequest, ...grpc.CallOption) (*libplugin.PublicKeyAuthResponse, error) {
	c.verifiedCalls++
	return &libplugin.PublicKeyAuthResponse{Upstream: c.verified}, c.verifiedErr
}

func TestPublicKeyDecisionBoundToCandidate(t *testing.T) {
	client := &publicKeyClient{callbacks: []string{"PublicKeyAuth"}}
	g := &GrpcPlugin{client: client}
	cfg, err := g.CreatePiperConfig()
	if err != nil {
		t.Fatal(err)
	}
	alice := mockConnMetadata{user: "alice", remoteAddr: mockAddr("client")}
	bob := mockConnMetadata{user: "bob", remoteAddr: mockAddr("client")}
	ctx := &PluginConnMeta{}
	key := mockPublicKey{}
	other := newTestHostKey(t)
	if _, err := cfg.PublicKeyCallback(alice, key, ctx); err == nil {
		t.Fatal("accepted missing legacy route")
	}
	client.policy = &libplugin.Upstream{Auth: libplugin.CreateRetryCurrentPluginAuth(map[string]string{"route": "stale"})}
	offer := func() {
		t.Helper()
		if up, err := cfg.PublicKeyCallback(alice, key, ctx); err != nil || up != nil {
			t.Fatalf("offer: %v, %v", up, err)
		}
	}
	offer()
	if _, err := cfg.VerifiedPublicKeyCallback(bob, key, ctx); err == nil {
		t.Fatal("accepted another user")
	}
	offer()
	if _, err := cfg.VerifiedPublicKeyCallback(alice, other, ctx); err == nil {
		t.Fatal("accepted another key")
	}
	offer()
	client.policyErr = errors.New("denied")
	if _, err := cfg.PublicKeyCallback(alice, other, ctx); !errors.Is(err, client.policyErr) {
		t.Fatalf("policy error: %v", err)
	}
	if _, err := cfg.VerifiedPublicKeyCallback(alice, key, ctx); err == nil || ctx.Metadata["route"] != "" {
		t.Fatal("a stale policy decision was applied")
	}

	client.policyErr = nil
	offer()
	client.policy = &libplugin.Upstream{Auth: libplugin.CreateRetryCurrentPluginAuth(map[string]string{"route": "latest"})}
	if _, err := cfg.PublicKeyCallback(alice, other, ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.VerifiedPublicKeyCallback(alice, other, ctx); err == nil || ctx.Metadata["route"] != "latest" {
		t.Fatalf("expected retry with the latest route, got %v, %v", ctx.Metadata, err)
	}
}

func TestVerifiedPublicKeyChainAndRetry(t *testing.T) {
	first := &publicKeyClient{
		callbacks: []string{"PublicKeyAuth"},
		policy:    &libplugin.Upstream{Auth: libplugin.CreateNextPluginAuth(map[string]string{"stage": "passed"})},
	}
	second := &publicKeyClient{
		callbacks: []string{"PublicKeyAuthVerified", "PublicKeyAuth"},
		policy:    &libplugin.Upstream{Auth: libplugin.CreateRetryCurrentPluginAuth(map[string]string{"retry": "wrong"})},
	}
	var chain ChainPlugins
	for _, c := range []*publicKeyClient{first, second} {
		if err := chain.Append(&GrpcPlugin{client: c}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &GrpcPluginConfig{}
	if err := chain.InstallPiperConfig(cfg); err != nil {
		t.Fatal(err)
	}
	conn := mockConnMetadata{user: "alice", remoteAddr: mockAddr("client")}
	ctx := &chainConnMeta{}
	offer := func() {
		t.Helper()
		if up, err := cfg.PublicKeyCallback(conn, mockPublicKey{}, ctx); err != nil || up != nil {
			t.Fatalf("offer: %v, %v", up, err)
		}
	}
	verify := func() error {
		t.Helper()
		up, err := cfg.VerifiedPublicKeyCallback(conn, mockPublicKey{}, ctx)
		if up != nil {
			t.Fatal("unexpected upstream connection")
		}
		return err
	}
	offer()
	if ctx.current != 0 || len(ctx.Metadata) != 0 {
		t.Fatal("unsigned offer advanced the chain")
	}
	if err := verify(); err != nil || ctx.current != 1 || ctx.Metadata["stage"] != "passed" {
		t.Fatalf("verified chain transition: %v, %v", ctx.Metadata, err)
	}
	if err := verify(); err == nil || second.verifiedCalls != 0 {
		t.Fatal("reused a decision from another stage")
	}
	offer()
	second.verifiedErr = errors.New("verified callback failed")
	if err := verify(); !errors.Is(err, second.verifiedErr) {
		t.Fatalf("verified RPC error: %v", err)
	}
	if err := verify(); err == nil || second.verifiedCalls != 1 {
		t.Fatal("reused a failed decision")
	}
	second.verifiedErr = nil
	offer()
	if err := verify(); err == nil || ctx.Metadata["retry"] != "" {
		t.Fatal("missing verified route fell back to the policy response")
	}
	second.verified = &libplugin.Upstream{Auth: libplugin.CreateRetryCurrentPluginAuth(map[string]string{"retry": "yes"})}
	offer()
	if ctx.Metadata["retry"] != "" {
		t.Fatal("unsigned offer applied retry metadata")
	}
	if err := verify(); err == nil || ctx.Metadata["retry"] != "yes" || ctx.current != 1 {
		t.Fatalf("verified retry: %v, %v", ctx.Metadata, err)
	}
}

func TestVerifiedPublicKeyRequiresPolicyRPC(t *testing.T) {
	g := &GrpcPlugin{client: &publicKeyClient{callbacks: []string{"PublicKeyAuthVerified"}}}
	if _, err := g.CreatePiperConfig(); err == nil {
		t.Fatal("accepted a verified callback without a policy callback")
	}
}
