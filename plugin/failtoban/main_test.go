//go:build full || e2e

package main

import (
	"testing"
	"time"

	gocache "github.com/patrickmn/go-cache"
	"github.com/tg123/sshpiper/libplugin"
)

func TestV2AuthFailuresAcrossConnections(t *testing.T) {
	config := newConfig(gocache.New(time.Hour, 0), 2, false, buildIPSet(nil))
	first := &libplugin.ConnMeta{FromAddr: "192.0.2.1:1001"}
	second := &libplugin.ConnMeta{FromAddr: "192.0.2.1:1002"}
	third := &libplugin.ConnMeta{FromAddr: "192.0.2.1:1003"}
	if err := config.NewConnectionCallback(first); err != nil {
		t.Fatal(err)
	}

	// The SDK delivers an upstream rejection to both callbacks.
	config.Peer.AuthFailed(&libplugin.AuthFailureEvent{Meta: first, Upstream: true, Method: "password"})
	config.UpstreamAuthFailureCallback(first, "password", nil, nil)
	if err := config.NewConnectionCallback(second); err != nil {
		t.Fatalf("banned after a single upstream failure: %v", err)
	}

	config.Peer.AuthFailed(&libplugin.AuthFailureEvent{Meta: second, Method: "route.lookup"})
	if err := config.NewConnectionCallback(third); err == nil {
		t.Fatal("downstream rejection did not trigger the ban")
	}
}

func TestRecoverAppliesOnlyAttributedFailures(t *testing.T) {
	cfg := newConfig(gocache.New(time.Hour, 0), 2, false, buildIPSet(nil))
	seen := &libplugin.ConnMeta{FromAddr: "192.0.2.1:22"}
	other := &libplugin.ConnMeta{FromAddr: "192.0.2.2:22"}
	for _, conn := range []*libplugin.ConnMeta{seen, other} {
		if err := cfg.NewConnectionCallback(conn); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Peer.Recover(&libplugin.OutcomeRecovery{Item: &libplugin.OutcomeRecovery_Gap{Gap: &libplugin.OutcomeGap{
		AuthFailed: 10, FailuresByIp: map[string]uint64{"192.0.2.1": 2}, UnattributedFailures: 8,
	}}})
	if cfg.NewConnectionCallback(seen) == nil || cfg.NewConnectionCallback(other) != nil {
		t.Fatal("recovery lost attributable counts or charged an unrelated IP")
	}
}
