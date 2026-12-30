package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"

	"github.com/tg123/sshpiper/cmd/sshpiperd/internal/plugin"
	"github.com/tg123/sshpiper/libplugin"
	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type observedSigner struct {
	ssh.Signer
	beforeSign func() error
}

func (s observedSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	if err := s.beforeSign(); err != nil {
		return nil, err
	}
	return s.Signer.Sign(r, data)
}

func TestPublicKeyUpstreamAfterSignature(t *testing.T) {
	for _, tc := range []struct {
		name     string
		verified bool
		abort    bool
		want     []string
	}{
		{"unsigned", false, true, []string{"policy", "sign"}},
		{"legacy", false, false, []string{"policy", "sign", "dial", "auth"}},
		{"verified", true, false, []string{"policy", "sign", "verified", "dial", "auth"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var events []string
			record := func(event string) {
				mu.Lock()
				defer mu.Unlock()
				events = append(events, event)
			}
			signer := observedSigner{genHostKey(t), func() error {
				record("sign")
				if tc.abort {
					return errors.New("client declined to sign")
				}
				return nil
			}}
			up, server := timeoutTestTCPPair(t)
			hostKey := genHostKey(t)
			upConfig := &ssh.ServerConfig{
				NoClientAuth: true,
				NoClientAuthCallback: func(ssh.ConnMetadata) (*ssh.Permissions, error) {
					record("auth")
					return nil, nil
				},
			}
			upConfig.AddHostKey(hostKey)
			route := &libplugin.Upstream{Uri: "test://upstream", Auth: libplugin.CreateNoneAuth()}
			cfg := libplugin.SshPiperPluginConfig{
				PublicKeyCallback: func(conn libplugin.ConnMetadata, key []byte) (*libplugin.Upstream, error) {
					record("policy")
					if conn.User() != "alice" || !bytes.Equal(key, signer.PublicKey().Marshal()) {
						return nil, errors.New("unexpected candidate")
					}
					if tc.verified {
						return nil, nil
					}
					return route, nil
				},
				CreateConnCallback: func(uri string) (net.Conn, error) {
					record("dial")
					if uri != route.Uri {
						return nil, errors.New("unexpected route")
					}
					go func() {
						_, _, _, _ = ssh.NewServerConn(server, upConfig)
					}()
					return up, nil
				},
			}
			if tc.verified {
				cfg.VerifiedPublicKeyCallback = func(conn libplugin.ConnMetadata, key []byte) (*libplugin.Upstream, error) {
					record("verified")
					if conn.User() != "alice" || !bytes.Equal(key, signer.PublicKey().Marshal()) {
						return nil, errors.New("unexpected verified candidate")
					}
					return route, nil
				}
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			g := grpc.NewServer()
			s, err := libplugin.NewFromGrpc(cfg, g, ln)
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = s.Serve() }()
			defer g.Stop()
			cc, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatal(err)
			}
			defer cc.Close()
			p, err := plugin.DialGrpc(cc)
			if err != nil {
				t.Fatal(err)
			}
			d := &daemon{config: &plugin.GrpcPluginConfig{}}
			if err := d.install(p); err != nil {
				t.Fatal(err)
			}
			d.config.AddHostKey(hostKey)
			down, client := timeoutTestTCPPair(t)
			clientDone := make(chan error, 1)
			go func() {
				_, _, _, err := ssh.NewClientConn(client, client.RemoteAddr().String(), &ssh.ClientConfig{
					User:            "alice",
					Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
					HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
				})
				clientDone <- err
			}()
			pipe, pipeErr := ssh.NewSSHPiperConn(down, &d.config.PiperConfig)
			if pipe != nil {
				defer pipe.Close()
			}
			clientErr := <-clientDone
			if (pipeErr != nil) != tc.abort || (clientErr != nil) != tc.abort {
				t.Fatalf("piper: %v; client: %v", pipeErr, clientErr)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(events, tc.want) {
				t.Fatalf("events: got %v, want %v", events, tc.want)
			}
		})
	}
}
