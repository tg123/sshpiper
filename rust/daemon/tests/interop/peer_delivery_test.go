//go:build rustdaemon

package interop_test

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tg123/sshpiper/libplugin"
	"golang.org/x/crypto/ssh"
)

func TestPeerStartupDeliveryWaitsForRecipient(t *testing.T) {
	_, key := daemonHostKey(t)
	published := make(chan struct{})
	immediate := make(chan struct{})
	var own atomic.Pointer[libplugin.PeerHost]
	got := make(chan string, 1)
	const topic = "startup"
	publisher := servePlugin(t, libplugin.SshPiperPluginConfig{Peer: &libplugin.PeerConfig{
		Start: func(ctx context.Context, host *libplugin.PeerHost) error {
			defer close(published)
			if err := host.Send(ctx, "grpc#3", topic, nil); err != nil {
				return err
			}
			select {
			case <-immediate: // no host stream to initialize
			case <-ctx.Done():
				return ctx.Err()
			}
			// Nothing may be dequeued from the uninitialized recipient.
			for range 32 {
				if err := host.Send(ctx, "grpc#2", topic, nil); err != nil {
					return err
				}
			}
			if err := host.Send(ctx, "grpc#2", topic, nil); err == nil {
				return fmt.Errorf("recipient dequeued a message before Ready")
			}
			return host.GlobalContext.Save(ctx, "startup-key", []byte("ready"))
		},
	}})
	var first sync.Once
	consumer := servePlugin(t, libplugin.SshPiperPluginConfig{Peer: &libplugin.PeerConfig{
		Start: func(ctx context.Context, host *libplugin.PeerHost) error {
			select {
			case <-published:
			case <-ctx.Done():
				return ctx.Err()
			}
			own.Store(host)
			return nil
		},
		Topics: map[string]func(context.Context, *libplugin.PluginMessage) error{
			topic: func(ctx context.Context, _ *libplugin.PluginMessage) error {
				first.Do(func() {
					if h := own.Load(); h != nil {
						v, _, _ := h.GlobalContext.Load(ctx, "startup-key")
						got <- string(v)
					} else {
						got <- "missing host"
					}
				})
				return nil
			},
		},
	}})
	hostless := servePlugin(t, libplugin.SshPiperPluginConfig{Peer: &libplugin.PeerConfig{
		Topics: map[string]func(context.Context, *libplugin.PluginMessage) error{
			topic: func(context.Context, *libplugin.PluginMessage) error { close(immediate); return nil },
		},
	}})
	cmd, addr := peerDaemon(t, key, publisher, consumer, hostless)
	startDaemon(t, cmd, addr)
	if value := peerReceive(t, got); value != "ready" {
		t.Fatalf("first message could not use initialized host: %q", value)
	}
}

func TestPeerSlowOutcomeRecovery(t *testing.T) {
	key, keyfile := daemonHostKey(t)
	upstream := peerUpstream(t, key, "pass")
	release := make(chan struct{})
	var unblock sync.Once
	defer unblock.Do(func() { close(release) })
	blocked := make(chan struct{})
	nextStart := make(chan struct{}, 1)
	gaps := make(chan *libplugin.OutcomeGap, 1)
	inventory := make(chan *libplugin.ConnMeta, 1)
	slow := servePlugin(t, libplugin.SshPiperPluginConfig{
		Peer: &libplugin.PeerConfig{
			Lookup: func(*libplugin.ConnMeta) (libplugin.RouteDecision, error) { return libplugin.RouteDecision_CLAIM, nil },
			Recover: func(item *libplugin.OutcomeRecovery) {
				if gap := item.GetGap(); gap != nil {
					gaps <- gap
				} else {
					inventory <- item.GetOpenPipe()
				}
			},
		},
		NoClientAuthCallback: func(libplugin.ConnMetadata) (*libplugin.Upstream, error) {
			return &libplugin.Upstream{Uri: "tcp://" + upstream, Auth: libplugin.CreatePasswordAuth([]byte("pass"))}, nil
		},
		PipeStartCallback: func(conn libplugin.ConnMetadata) {
			if conn.User() == "first" {
				close(blocked)
				<-release
			} else {
				nextStart <- struct{}{}
			}
		},
		PipeErrorCallback:       func(libplugin.ConnMetadata, error) {},
		PipeCreateErrorCallback: func(string, error) {},
	})
	const failures = 280
	var count atomic.Uint64
	drained := make(chan struct{})
	addFailures := func(n uint64) {
		if n != 0 && count.Add(n) == failures+1 { // includes the TCP readiness probe
			close(drained)
		}
	}
	closed := make(chan string, 2)
	fast := servePlugin(t, libplugin.SshPiperPluginConfig{
		Peer: &libplugin.PeerConfig{Recover: func(item *libplugin.OutcomeRecovery) {
			addFailures(item.GetGap().GetCreateFailed())
		}},
		PipeCreateErrorCallback: func(string, error) { addFailures(1) },
		PipeErrorCallback:       func(conn libplugin.ConnMetadata, _ error) { closed <- conn.User() },
	})
	cmd, addr := peerDaemon(t, keyfile, slow, fast)
	startDaemon(t, cmd, addr)
	dial := func(user string) *ssh.Client {
		t.Helper()
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: user, HostKeyCallback: ssh.FixedHostKey(key.PublicKey()), Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	first := dial("first")
	peerReceive(t, blocked)
	timer := time.NewTimer(11 * time.Second) // exceeds the ordinary peer RPC deadline
	defer timer.Stop()
	dial("still-open")
	for range failures {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	select {
	case <-drained:
	case <-time.After(30 * time.Second):
		t.Fatalf("independent observer received %d failures", count.Load())
	}
	first.Close()
	if user := peerReceive(t, closed); user != "first" {
		t.Fatalf("unexpected close for %q", user)
	}
	select {
	case <-nextStart:
		t.Fatal("second callback ran while the first callback was still active")
	case <-timer.C:
	}
	unblock.Do(func() { close(release) })
	peerReceive(t, nextStart)
	gap := peerReceive(t, gaps)
	if gap.Closed != 1 || gap.CreateFailed == 0 || gap.FailuresByIp["127.0.0.1"] != gap.CreateFailed {
		t.Fatalf("missing lifecycle gap or per-IP failure count: %v", gap)
	}
	if conn := peerReceive(t, inventory); conn.GetUserName() != "still-open" || conn.GetUniqId() == "" {
		t.Fatalf("wrong live-pipe inventory: %v", conn)
	}
}
