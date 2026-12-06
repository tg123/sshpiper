//go:build rustdaemon

package interop_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tg123/sshpiper/libplugin"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
)

func peerDaemon(t *testing.T, key string, plugins ...[]string) (*exec.Cmd, string) {
	t.Helper()
	address := freeAddress(t)
	_, port, _ := net.SplitHostPort(address)
	args := []string{"--address", "127.0.0.1", "--port", port, "--server-key", key}
	for i, p := range plugins {
		if i != 0 {
			args = append(args, "--")
		}
		args = append(args, p...)
	}
	return exec.Command(os.Getenv("SSHPIPERD_RUST_DAEMON"), args...), address
}

func peerReceive[T any](t *testing.T, stream <-chan T) T {
	t.Helper()
	select {
	case v := <-stream:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for peer callback")
		var zero T
		return zero
	}
}

func peerUpstream(t *testing.T, signer ssh.Signer, password string) string {
	t.Helper()
	return peerSSHServer(t, signer, &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) != password {
			return nil, fmt.Errorf("wrong password")
		}
		return nil, nil
	}})
}

func peerSSHServer(t *testing.T, signer ssh.Signer, server *ssh.ServerConfig) string {
	t.Helper()
	server.AddHostKey(signer)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				conn, channels, requests, err := ssh.NewServerConn(c, server)
				if err == nil {
					go ssh.DiscardRequests(requests)
					for ch := range channels {
						_ = ch.Reject(ssh.UnknownChannelType, "no channels")
					}
					_ = conn.Close()
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func TestPeerRoutes(t *testing.T) {
	host, hostfile := daemonHostKey(t)
	goodKey, _ := daemonHostKey(t)
	badKey, _ := daemonHostKey(t)
	const password = "test-route-password"
	const otp = "test-challenge-answer"
	upstream := peerUpstream(t, host, password)
	root := t.TempDir()
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, user := range []string{"alice", "bob", "offline", "badpass"} {
		dir := filepath.Join(root, user)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(dir, "sshpiper_upstream"), upstream+"\n")
	}
	config := filepath.Join(root, "routes.yaml")
	write(filepath.Join(root, "authorized"), string(ssh.MarshalAuthorizedKey(goodKey.PublicKey())))
	write(config, fmt.Sprintf(`version: "1.0"
pipes:
- from: [{username: alice, authorized_keys: authorized}]
  to: {host: "%s"}
- from: [{username: offline}]
  to: {host: "%s"}
- from: [{username: badpass}]
  to: {host: "%s"}
`, upstream, freeAddress(t), upstream))
	bin := filepath.Dir(os.Getenv("SSHPIPERD_RUST_FIXED_PLUGIN"))
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	yaml := []string{filepath.Join(bin, "yaml"+suffix), "--config", config, "--no-check-perm"}
	workingdir := []string{filepath.Join(bin, "workingdir"+suffix), "--root", root, "--no-check-perm"}

	var challenges atomic.Int32
	check := servePlugin(t, libplugin.SshPiperPluginConfig{Peer: &libplugin.PeerConfig{
		Challenge: func(meta *libplugin.ConnMeta, client libplugin.KeyboardInteractiveChallenge) error {
			if len(meta.GetAuthContext().GetVerifiedBy()) != 0 {
				return fmt.Errorf("unexpected preexisting fact")
			}
			challenges.Add(1)
			a, err := client("", "", "OTP?", false)
			if err != nil || a != otp {
				return fmt.Errorf("wrong answer")
			}
			return nil
		},
	}})
	previous := make(chan *libplugin.RegisterRequest, 1)
	closed := make(chan *libplugin.ConnMeta, 4)
	failed := make(chan *libplugin.AuthFailureEvent, 32)
	setup := make(chan string, 8)
	observer := servePlugin(t, libplugin.SshPiperPluginConfig{
		Peer: &libplugin.PeerConfig{
			Register: func(req *libplugin.RegisterRequest, _ *libplugin.Registration) error {
				previous <- req
				return nil
			},
			AuthFailed: func(e *libplugin.AuthFailureEvent) { failed <- e },
		},
		PipeErrorCallback:       func(meta libplugin.ConnMetadata, _ error) { closed <- meta.(*libplugin.ConnMeta) },
		PipeCreateErrorCallback: func(addr string, _ error) { setup <- addr },
	})
	cmd, address := peerDaemon(t, hostfile, check, yaml, observer, workingdir)
	logs := startDaemon(t, cmd, address)
	reg := peerReceive(t, previous)
	if reg.InstanceId != "grpc#2" || len(reg.Previous) != 2 || reg.Previous[0].InstanceId != "grpc" ||
		reg.Previous[1].InstanceId != "yaml" || !slices.Contains(reg.Previous[1].Callbacks, "route.lookup") {
		t.Fatalf("unexpected registration: %v", reg)
	}
	// startDaemon's raw TCP readiness probe is a genuine SSH setup failure.
	peerReceive(t, setup)
	dial := func(user, pass string) (*ssh.Client, error) {
		t.Helper()
		return ssh.Dial("tcp", address, &ssh.ClientConfig{
			User: user, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()),
			Auth: []ssh.AuthMethod{
				ssh.KeyboardInteractive(func(_, _ string, qs []string, echo []bool) ([]string, error) {
					if !slices.Equal(qs, []string{"OTP?"}) || !slices.Equal(echo, []bool{false}) {
						return nil, fmt.Errorf("unexpected challenge")
					}
					return []string{otp}, nil
				}), ssh.PublicKeys(badKey), ssh.Password(pass),
			}, Timeout: 5 * time.Second,
		})
	}
	client, err := dial("bob", password)
	if err != nil {
		t.Fatalf("workingdir fallback: %v\n%s", err, logs.text())
	}
	client.Close()
	meta := peerReceive(t, closed)
	if meta.UserName != "bob" || meta.UniqId == "" || !slices.Equal(meta.AuthContext.VerifiedBy, []string{"grpc"}) ||
		len(meta.Metadata) != 0 || challenges.Load() != 1 {
		t.Fatalf("wrong context/challenge count: %v, %d", meta, challenges.Load())
	}
	for _, tc := range []struct{ user, pass string }{{"alice", password}, {"offline", password}, {"badpass", "wrong-upstream-secret"}, {"missing", password}} {
		if c, err := dial(tc.user, tc.pass); err == nil {
			c.Close()
			t.Fatalf("unexpectedly authenticated %s", tc.user)
		} else if !strings.Contains(err.Error(), "unable to authenticate") {
			t.Fatalf("%s: want SSH authentication failure, got %v", tc.user, err)
		}
	}
	peerReceive(t, setup) // offline: an upstream dial failure
	if err := os.Remove(config); err != nil {
		t.Fatal(err)
	}
	if c, err := dial("bob", password); err == nil {
		c.Close()
		t.Fatal("unreadable YAML fell through")
	}
	seen := map[string]bool{}
	for !seen["badpass"] || !seen["alice"] || !seen["bob"] {
		event := peerReceive(t, failed)
		if !event.Meta.GetAuthContext().VerifiedByInstance("grpc") || len(event.Meta.Metadata) != 0 {
			t.Fatalf("unexpected failure context: %v", event)
		}
		blob, err := proto.Marshal(event)
		if err != nil || bytes.Contains(blob, []byte(password)) || bytes.Contains(blob, []byte(otp)) || bytes.Contains(blob, []byte("wrong-upstream-secret")) {
			t.Fatal("failure event contained a secret or could not be decoded")
		}
		if event.Meta.UserName != "bob" || event.Method == "route.lookup" {
			seen[event.Meta.UserName] = event.Upstream == (event.Meta.UserName == "badpass")
		}
	}
	select {
	case <-setup:
		t.Fatal("authentication rejection reported as a pipe setup failure")
	default:
	}
	if strings.Contains(logs.text(), password) || strings.Contains(logs.text(), otp) || strings.Contains(logs.text(), "wrong-upstream-secret") {
		t.Fatal("credential appeared in logs")
	}
}

func TestPeerSharedDataCannotPassAChallenge(t *testing.T) {
	key, keyPath := daemonHostKey(t)
	var lookups atomic.Int32
	failures := make(chan *libplugin.AuthFailureEvent, 2)
	first := servePlugin(t, libplugin.SshPiperPluginConfig{Peer: &libplugin.PeerConfig{
		Start: func(ctx context.Context, host *libplugin.PeerHost) error {
			if err := host.GlobalContext.Save(ctx, "otp.verified", []byte("yes")); err != nil {
				return err
			}
			return host.Publish(ctx, "otp.verified", []byte("yes"))
		},
		Challenge: func(m *libplugin.ConnMeta, _ libplugin.KeyboardInteractiveChallenge) error {
			if len(m.GetAuthContext().GetVerifiedBy()) != 0 {
				return fmt.Errorf("unexpected preexisting fact")
			}
			return nil
		},
		AuthFailed: func(event *libplugin.AuthFailureEvent) { failures <- event },
	}})
	second := servePlugin(t, libplugin.SshPiperPluginConfig{
		Peer: &libplugin.PeerConfig{
			Challenge: func(m *libplugin.ConnMeta, _ libplugin.KeyboardInteractiveChallenge) error {
				if !slices.Equal(m.GetAuthContext().GetVerifiedBy(), []string{"grpc"}) {
					t.Error("second challenge missing first issuer or has extra facts")
				}
				return fmt.Errorf("private-challenge-error")
			},
			Topics: map[string]func(context.Context, *libplugin.PluginMessage) error{
				"otp.verified": func(context.Context, *libplugin.PluginMessage) error { return nil },
			},
			Lookup: func(*libplugin.ConnMeta) (libplugin.RouteDecision, error) {
				lookups.Add(1)
				return libplugin.RouteDecision_CLAIM, nil
			},
		},
		NoClientAuthCallback: func(libplugin.ConnMetadata) (*libplugin.Upstream, error) {
			return nil, fmt.Errorf("unexpected route auth")
		},
	})
	cmd, addr := peerDaemon(t, keyPath, first, second)
	logs := startDaemon(t, cmd, addr)
	for _, user := range []string{"alice", "bob"} {
		client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User: user, HostKeyCallback: ssh.FixedHostKey(key.PublicKey()),
			Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) { return nil, nil })},
		})
		if err == nil {
			client.Close()
			t.Fatal("denied challenge accepted")
		}
		event := peerReceive(t, failures)
		if event.Method != "auth.challenge" || event.Meta.UserName != user || !slices.Equal(event.Meta.GetAuthContext().GetVerifiedBy(), []string{"grpc"}) {
			t.Fatalf("wrong failure or attestation: %v", event)
		}
	}
	if lookups.Load() != 0 || strings.Contains(logs.text(), "private-challenge-error") {
		t.Fatal("failed challenge reached lookup or leaked plugin error")
	}
}

func TestPeerChallengeThenNoneAuth(t *testing.T) {
	key, keyPath := daemonHostKey(t)
	const password = "upstream-test-password"
	upstream := peerUpstream(t, key, password)
	var noneCalls atomic.Int32
	plugin := servePlugin(t, libplugin.SshPiperPluginConfig{
		Peer: &libplugin.PeerConfig{
			Challenge: func(_ *libplugin.ConnMeta, prompt libplugin.KeyboardInteractiveChallenge) error {
				answer, err := prompt("", "", "Code?", false)
				if err != nil || answer != "test-code" {
					return fmt.Errorf("challenge not completed")
				}
				return nil
			},
			Lookup: func(meta *libplugin.ConnMeta) (libplugin.RouteDecision, error) {
				if !slices.Equal(meta.GetAuthContext().GetVerifiedBy(), []string{"grpc"}) {
					return libplugin.RouteDecision_DENY, fmt.Errorf("missing challenge issuer")
				}
				return libplugin.RouteDecision_CLAIM, nil
			},
		},
		NextAuthMethodsCallback: func(meta libplugin.ConnMetadata) ([]string, error) {
			if meta.User() == "allowed" {
				return []string{"none"}, nil
			}
			return nil, nil
		},
		NoClientAuthCallback: func(libplugin.ConnMetadata) (*libplugin.Upstream, error) {
			noneCalls.Add(1)
			return &libplugin.Upstream{Uri: "tcp://" + upstream, Auth: libplugin.CreatePasswordAuth([]byte(password))}, nil
		},
	})
	cmd, addr := peerDaemon(t, keyPath, plugin)
	startDaemon(t, cmd, addr)
	for _, user := range []string{"allowed", "not-advertised"} {
		client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User: user, HostKeyCallback: ssh.FixedHostKey(key.PublicKey()),
			Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) { return []string{"test-code"}, nil })},
		})
		if err == nil {
			client.Close()
		}
		if (err == nil) != (user == "allowed") || noneCalls.Load() != 1 {
			t.Fatalf("%s: err=%v, none callbacks=%d", user, err, noneCalls.Load())
		}
	}
}

func TestPeerMethodDiscoveryFailure(t *testing.T) {
	key, keyPath := daemonHostKey(t)
	const private = "private-route-retry-data"
	failed := make(chan *libplugin.AuthFailureEvent, 4)
	plugin := servePlugin(t, libplugin.SshPiperPluginConfig{
		Peer: &libplugin.PeerConfig{
			Lookup:     func(*libplugin.ConnMeta) (libplugin.RouteDecision, error) { return libplugin.RouteDecision_CLAIM, nil },
			AuthFailed: func(e *libplugin.AuthFailureEvent) { failed <- e },
		},
		NextAuthMethodsCallback: func(meta libplugin.ConnMetadata) ([]string, error) {
			if meta.User() == "retry" && meta.GetMeta("private") == "" {
				return []string{"none"}, nil
			}
			return nil, fmt.Errorf("discovery error: %s", private)
		},
		NoClientAuthCallback: func(libplugin.ConnMetadata) (*libplugin.Upstream, error) {
			return &libplugin.Upstream{Auth: libplugin.CreateRetryCurrentPluginAuth(map[string]string{"private": private})}, nil
		},
	})
	cmd, addr := peerDaemon(t, keyPath, plugin)
	logs := startDaemon(t, cmd, addr)
	for _, user := range []string{"initial", "retry"} {
		client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: user, HostKeyCallback: ssh.FixedHostKey(key.PublicKey())})
		if err == nil {
			client.Close()
			t.Fatalf("%s: method discovery error permitted login", user)
		}
		event := peerReceive(t, failed)
		if event.Meta.UserName != user || event.Method != "route.auth" || event.Upstream || len(event.Meta.Metadata) != 0 {
			t.Fatalf("%s: unexpected discovery failure: %v", user, event)
		}
		wire, err := proto.Marshal(event)
		if err != nil || bytes.Contains(wire, []byte(private)) || strings.Contains(logs.text(), private) {
			t.Fatal("private discovery state appeared in an event or logs")
		}
	}
}

func TestPeerLoginGraceOutcomes(t *testing.T) {
	key, keyPath := daemonHostKey(t)
	wait := make(chan struct{})
	defer close(wait)
	stalled, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	upstream := peerSSHServer(t, key, &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		<-wait
		return nil, nil
	}})
	type outcome struct {
		auth  *libplugin.AuthFailureEvent
		setup string
	}
	events := make(chan outcome, 8)
	plugin := servePlugin(t, libplugin.SshPiperPluginConfig{
		Peer: &libplugin.PeerConfig{
			Challenge: func(meta *libplugin.ConnMeta, _ libplugin.KeyboardInteractiveChallenge) error {
				if meta.UserName == "challenge" {
					<-wait
				}
				return nil
			},
			Lookup:     func(*libplugin.ConnMeta) (libplugin.RouteDecision, error) { return libplugin.RouteDecision_CLAIM, nil },
			AuthFailed: func(e *libplugin.AuthFailureEvent) { events <- outcome{auth: e} },
		},
		PasswordCallback: func(meta libplugin.ConnMetadata, _ []byte) (*libplugin.Upstream, error) {
			if meta.User() == "claimant" {
				<-wait
			}
			if meta.User() == "upstream-auth" {
				return &libplugin.Upstream{Uri: "tcp://" + upstream, Auth: libplugin.CreatePasswordAuth([]byte("test-secret"))}, nil
			}
			return &libplugin.Upstream{Uri: "tcp://" + stalled.Addr().String()}, nil
		},
		PipeCreateErrorCallback: func(addr string, _ error) { events <- outcome{setup: addr} },
	})
	cmd, addr := peerDaemon(t, keyPath, plugin)
	cmd.Env = append(os.Environ(), "SSHPIPERD_LOGIN_GRACE_TIME=2s")
	startDaemon(t, cmd, addr)
	if peerReceive(t, events).setup == "" {
		t.Fatal("transport readiness probe did not report a setup failure")
	}
	for _, tc := range []struct{ user, method string }{{"challenge", "auth.challenge"}, {"claimant", "password"}, {"upstream-auth", "password"}, {"upstream-setup", ""}} {
		client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User: tc.user, HostKeyCallback: ssh.FixedHostKey(key.PublicKey()),
			Auth: []ssh.AuthMethod{
				ssh.KeyboardInteractive(func(_, _ string, _ []string, _ []bool) ([]string, error) { return nil, nil }),
				ssh.Password("test-secret"),
			},
		})
		if err == nil {
			client.Close()
			t.Fatalf("%s: stalled login succeeded", tc.user)
		}
		notice := peerReceive(t, events)
		if tc.method == "" {
			if notice.setup == "" {
				t.Fatalf("%s: expected upstream setup failure, got %v", tc.user, notice.auth)
			}
			continue
		}
		e := notice.auth
		if e == nil || e.Method != tc.method || e.Upstream != (tc.user == "upstream-auth") || e.Meta.UserName != tc.user || e.Meta.UniqId == "" ||
			len(e.Meta.Metadata) != 0 || e.Meta.GetAuthContext().VerifiedByInstance("grpc") != (tc.user != "challenge") {
			t.Fatalf("%s: unexpected login grace outcome: auth=%v setup=%q", tc.user, e, notice.setup)
		}
	}
}

func TestPeerExclusiveAndMixedRegistration(t *testing.T) {
	_, key := daemonHostKey(t)
	banner := func() []string {
		return servePlugin(t, libplugin.SshPiperPluginConfig{Peer: &libplugin.PeerConfig{}, BannerCallback: func(libplugin.ConnMetadata) string { return "test" }})
	}
	a, b := banner(), banner()
	legacy := servePlugin(t, libplugin.SshPiperPluginConfig{})
	for _, tc := range []struct {
		p, q []string
		want string
	}{
		{a, b, "cannot register auth.banner for grpc#2: already registered by grpc"},
		{b, a, "cannot register auth.banner for grpc#2: already registered by grpc"},
		{a, legacy, "cannot mix v1 and v2"},
		{legacy, a, "cannot mix v1 and v2"},
	} {
		cmd, addr := peerDaemon(t, key, tc.p, tc.q)
		if output, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(output), tc.want) || strings.Contains(string(output), "sshpiperd is listening") {
			t.Fatalf("startup: %v, %s", err, output)
		}
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			t.Fatal("failed startup left listener running")
		}
	}
}

func TestPeerHostServices(t *testing.T) {
	key, keyPath := daemonHostKey(t)
	upstream := peerUpstream(t, key, "test")
	const topic = "routes.changed"
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var peers [][]string
	var hosts []chan *libplugin.PeerHost
	var inboxes []chan *libplugin.PluginMessage
	closed := make(chan struct{}, 1)
	for i := range 3 {
		h := make(chan *libplugin.PeerHost, 1)
		hosts = append(hosts, h)
		inbox := make(chan *libplugin.PluginMessage, 8)
		inboxes = append(inboxes, inbox)
		sub := topic
		if i == 2 {
			sub = "other"
		}
		var own atomic.Pointer[libplugin.PeerHost]
		p := &libplugin.PeerConfig{
			Start: func(ctx context.Context, host *libplugin.PeerHost) error {
				if _, found, err := host.GlobalContext.Load(ctx, "persist"); err != nil || found {
					return fmt.Errorf("expected missing startup key: found=%v err=%v", found, err)
				}
				own.Store(host)
				h <- host
				return nil
			},
			Topics: map[string]func(context.Context, *libplugin.PluginMessage) error{
				sub: func(_ context.Context, msg *libplugin.PluginMessage) error { inbox <- msg; return nil },
			},
		}
		config := libplugin.SshPiperPluginConfig{Peer: p}
		if i == 0 {
			p.Lookup = func(*libplugin.ConnMeta) (libplugin.RouteDecision, error) { return libplugin.RouteDecision_CLAIM, nil }
			config.PasswordCallback = func(_ libplugin.ConnMetadata, password []byte) (*libplugin.Upstream, error) {
				if err := own.Load().GlobalContext.Save(ctx, "persist", []byte("across-disconnect")); err != nil {
					return nil, err
				}
				return &libplugin.Upstream{Uri: "tcp://" + upstream, Auth: libplugin.CreatePasswordAuth(password)}, nil
			}
			config.PipeErrorCallback = func(libplugin.ConnMetadata, error) { closed <- struct{}{} }
		}
		peers = append(peers, servePlugin(t, config))
	}
	// Keep the plugin servers alive across the daemon restart.
	for _, run := range []string{"initial", "restart"} {
		t.Run(run, func(t *testing.T) {
			cmd, address := peerDaemon(t, keyPath, peers...)
			startDaemon(t, cmd, address)
			a, b := peerReceive(t, hosts[0]), peerReceive(t, hosts[1])
			peerReceive(t, hosts[2])
			if run == "restart" {
				return
			}
			c, err := ssh.Dial("tcp", address, &ssh.ClientConfig{User: "user", HostKeyCallback: ssh.FixedHostKey(key.PublicKey()), Auth: []ssh.AuthMethod{ssh.Password("test")}})
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
			peerReceive(t, closed)
			if value, ok, err := b.GlobalContext.Load(ctx, "persist"); err != nil || !ok || string(value) != "across-disconnect" {
				t.Fatalf("cross-plugin load after close: %q %v %v", value, ok, err)
			}
			if err := a.GlobalContext.Save(ctx, "persist", make([]byte, 65537)); err == nil {
				t.Fatal("accepted oversized replacement")
			}
			if value, _, err := b.GlobalContext.Load(ctx, "persist"); err != nil || string(value) != "across-disconnect" {
				t.Fatal("rejected write changed stored value")
			}
			if err := b.GlobalContext.Save(ctx, "persist", nil); err != nil {
				t.Fatal(err)
			}
			if value, ok, err := a.GlobalContext.Load(ctx, "persist"); err != nil || !ok || len(value) != 0 {
				t.Fatal("empty value reported missing")
			}
			if err := a.Publish(ctx, topic, []byte("broadcast")); err != nil {
				t.Fatal(err)
			}
			if err := b.Send(ctx, "grpc", topic, []byte("direct")); err != nil {
				t.Fatal(err)
			}
			if err := b.Send(ctx, "unknown", topic, nil); err == nil {
				t.Fatal("accepted unknown recipient")
			}
			if err := b.Send(ctx, "grpc#3", topic, nil); err == nil {
				t.Fatal("accepted unsupported topic")
			}
			for _, tc := range []struct {
				i               int
				sender, payload string
			}{{0, "grpc", "broadcast"}, {1, "grpc", "broadcast"}, {0, "grpc#2", "direct"}} {
				msg := peerReceive(t, inboxes[tc.i])
				if msg.Sender != tc.sender || msg.Topic != topic || string(msg.Payload) != tc.payload {
					t.Fatalf("wrong delivery: %v", msg)
				}
			}
			// FIFO barriers make negative delivery assertions deterministic.
			for i, name := range []string{"grpc#2", "grpc#3"} {
				sub := []string{topic, "other"}[i]
				if err := a.Send(ctx, name, sub, []byte("barrier")); err != nil {
					t.Fatal(err)
				}
				if msg := peerReceive(t, inboxes[i+1]); string(msg.Payload) != "barrier" {
					t.Fatalf("unexpected extra delivery: %v", msg)
				}
			}
		})
	}
}
