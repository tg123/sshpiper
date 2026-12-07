//go:build rustdaemon

package interop_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tg123/sshpiper/libplugin"
	"golang.org/x/crypto/ssh"
)

func hookPipe(t testing.TB, grants []string, peers ...*libplugin.PeerConfig) *ssh.Client {
	t.Helper()
	return hookPipeArgs(t, nil, grants, peers...)
}

func hookPipeArgs(t testing.TB, args, grants []string, peers ...*libplugin.PeerConfig) *ssh.Client {
	t.Helper()
	key, keyfile := daemonHostKey(t)
	server := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	server.AddHostKey(key)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, chs, reqs, err := ssh.NewServerConn(c, server)
		if err != nil {
			return
		}
		go func() {
			for req := range reqs {
				_ = req.Reply(true, req.Payload)
			}
		}()
		for incoming := range chs {
			ch, reqs, err := incoming.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			go func() { defer ch.Close(); _, _ = io.Copy(ch, ch) }()
		}
	}()
	for _, g := range grants {
		args = append(args, "--packet-hook", g)
	}
	args = append(args, os.Getenv("SSHPIPERD_RUST_FIXED_PLUGIN"), "--target", l.Addr().String())
	cmds := [][]string{args}
	for _, peer := range peers {
		cmds = append(cmds, servePlugin(t, libplugin.SshPiperPluginConfig{Peer: peer}))
	}
	cmd, addr := peerDaemon(t, keyfile, cmds...)
	cmd.Env = append(os.Environ(), "SSHPIPERD_PLUGIN_PATH="+filepath.Dir(os.Getenv("SSHPIPERD_RUST_FIXED_PLUGIN")))
	startDaemon(t, cmd, addr)
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "test", Auth: []ssh.AuthMethod{ssh.Password("test")}, HostKeyCallback: ssh.FixedHostKey(key.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func TestPacketHooks(t *testing.T) {
	// No decoder is needed for either filter: the complete SSH global request
	// must be forwarded byte-for-byte, including the unknown extension body.
	var first, second atomic.Int32
	seen := make(chan *libplugin.PacketSample, 4)
	host := make(chan *libplugin.PeerHost, 1)
	a := &libplugin.PeerConfig{FilterPacket: func(_ context.Context, p *libplugin.PacketSample) (*libplugin.FilterResult, error) {
		first.Add(1)
		return &libplugin.FilterResult{Decision: libplugin.FilterResult_DROP, Detach: true}, nil
	}}
	b := &libplugin.PeerConfig{FilterPacket: func(_ context.Context, p *libplugin.PacketSample) (*libplugin.FilterResult, error) {
		second.Add(1)
		return &libplugin.FilterResult{Decision: libplugin.FilterResult_PASS}, nil
	}, Start: func(_ context.Context, h *libplugin.PeerHost) error { host <- h; return nil }, ObservePackets: func(stream libplugin.PacketStream) error {
		for {
			b, err := stream.Recv()
			if err != nil {
				return err
			}
			for _, p := range b.Packets {
				seen <- p
			}
			if b.Finished {
				return nil
			}
		}
	}}
	client := hookPipe(t, []string{"grpc:filter:up:80", "grpc#2:filter:up:80", "grpc#2:observe:up:80"}, a, b)
	if _, _, err := client.SendRequest("dropped@test", false, nil); err != nil {
		t.Fatal(err)
	}
	msg := []byte{0, 255, 1, 7, 0, 9}
	send := func() {
		t.Helper()
		ok, reply, err := client.SendRequest("opaque@test", true, msg)
		if err != nil || !ok || !bytes.Equal(reply, msg) {
			t.Fatalf("opaque round trip: %v %x %v", ok, reply, err)
		}
	}
	send()
	p := peerReceive(t, seen)
	raw := ssh.Marshal(struct {
		Type byte
		Name string
		Want bool
		Body []byte `ssh:"rest"`
	}{80, "opaque@test", true, msg})
	if !bytes.Equal(raw, p.Payload) || p.Direction != libplugin.PacketDirection_TO_UPSTREAM || p.Sequence != 1 || p.UnixNanos <= 0 {
		t.Fatalf("unexpected final packet %v", p)
	}
	h := peerReceive(t, host)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := h.Detach(ctx, p.PipeId, "packet.observe"); err != nil {
		t.Fatal(err)
	}
	if err := h.Detach(ctx, "another-pipe", "packet.observe"); err == nil {
		t.Fatal("detached unknown pipe")
	}
	send()
	if first.Load() != 1 || second.Load() != 2 {
		t.Fatalf("wrong filter dispatch: %d %d", first.Load(), second.Load())
	}
	client.Close()
	select {
	case p := <-seen:
		t.Fatalf("detached observer saw %v", p)
	default:
	}
}

func TestPacketHookGrantRequired(t *testing.T) {
	_, key := daemonHostKey(t)
	peer := servePlugin(t, libplugin.SshPiperPluginConfig{Peer: &libplugin.PeerConfig{FilterPacket: func(context.Context, *libplugin.PacketSample) (*libplugin.FilterResult, error) {
		panic("not registered")
	}}})
	for _, params := range [][]string{nil, {"--packet-hook", "grpc:filter:up:50"}} {
		cmd, _ := peerDaemon(t, key, append(slices.Clone(params), peer...))
		if output, err := cmd.CombinedOutput(); err == nil || !bytes.Contains(output, []byte("grant")) && !bytes.Contains(output, []byte("connection-layer")) {
			t.Fatalf("untrusted grant: %v %s", err, output)
		}
	}
}

func TestNoMatchingPacketHookRPC(t *testing.T) {
	var calls atomic.Int32
	peer := &libplugin.PeerConfig{
		FilterPacket: func(context.Context, *libplugin.PacketSample) (*libplugin.FilterResult, error) {
			calls.Add(1)
			return &libplugin.FilterResult{Decision: libplugin.FilterResult_PASS}, nil
		},
		ObservePackets: func(libplugin.PacketStream) error { calls.Add(1); return nil },
	}
	c := hookPipe(t, []string{"grpc:filter:up:254", "grpc:filter:down:254", "grpc:observe:up:254", "grpc:observe:down:254"}, peer)
	input := []byte("unchanged")
	ok, got, err := c.SendRequest("opaque@test", true, input)
	if !ok || err != nil || !bytes.Equal(got, input) {
		t.Fatalf("request changed: %t %x %v", ok, got, err)
	}
	c.Close()
	if n := calls.Load(); n != 0 {
		t.Fatalf("made %d RPCs for unmatched packets", n)
	}
}

func TestInvalidFilterDecisionClosesPipe(t *testing.T) {
	client := hookPipe(t, []string{"grpc:filter:up:80"}, &libplugin.PeerConfig{FilterPacket: func(context.Context, *libplugin.PacketSample) (*libplugin.FilterResult, error) {
		return &libplugin.FilterResult{}, nil
	}})
	if ok, _, err := client.SendRequest("invalid@test", true, nil); err == nil || ok {
		t.Fatalf("invalid decision forwarded: %v %v", ok, err)
	}
}

func TestSlowPacketObserver(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	loss := make(chan uint64, 1)
	peer := &libplugin.PeerConfig{ObservePackets: func(s libplugin.PacketStream) error {
		close(entered)
		select {
		case <-release:
		case <-s.Context().Done():
			return s.Context().Err()
		}
		var missed uint64
		for {
			b, err := s.Recv()
			if err != nil {
				return err
			}
			missed += b.LostBefore
			if b.Finished {
				loss <- missed
				return nil
			}
		}
	}}
	c := hookPipe(t, []string{"grpc:observe:up:94"}, peer)
	ch, req, err := c.OpenChannel("opaque@test", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(req)
	buf := bytes.Repeat([]byte{123}, 32768)
	done := make(chan error, 1)
	go func() {
		for range 1024 {
			if _, err := ch.Write(buf); err != nil {
				done <- err
				return
			}
		}
		done <- ch.CloseWrite()
	}()
	n, err := io.Copy(io.Discard, ch)
	if err != nil || n != int64(len(buf)*1024) {
		t.Fatalf("stalled observer blocked forwarding: %d %v", n, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	peerReceive(t, entered)
	close(release)
	c.Close()
	if n := peerReceive(t, loss); n == 0 {
		t.Fatal("observer failed to report dropped packets")
	}
}

func BenchmarkPacketHooks(b *testing.B) {
	for _, mode := range []string{"disabled", "recorder", "filter"} {
		b.Run(mode, func(b *testing.B) {
			var args, grants []string
			var peers []*libplugin.PeerConfig
			switch mode {
			case "filter":
				grants = []string{"grpc:filter:up:94", "grpc:filter:down:94"}
				peers = []*libplugin.PeerConfig{{FilterPacket: func(context.Context, *libplugin.PacketSample) (*libplugin.FilterResult, error) {
					return &libplugin.FilterResult{Decision: libplugin.FilterResult_PASS}, nil
				}}}
			case "recorder":
				args = []string{"--screen-recording-dir", b.TempDir()}
			}
			c := hookPipeArgs(b, args, grants, peers...)
			ch, req, err := c.OpenChannel("session", nil)
			if err != nil {
				b.Fatal(err)
			}
			defer ch.Close()
			go ssh.DiscardRequests(req)
			if _, err := ch.SendRequest("shell", false, nil); err != nil {
				b.Fatal(err)
			}
			for _, tc := range []struct {
				name string
				size int
			}{{"rtt", 1}, {"echo", 256 << 10}} {
				b.Run(tc.name, func(b *testing.B) {
					buf := bytes.Repeat([]byte("x"), tc.size)
					if tc.size > 1 {
						b.SetBytes(int64(len(buf)))
					}
					for b.Loop() {
						if _, err := ch.Write(buf); err != nil {
							b.Fatal(err)
						}
						if _, err := io.ReadFull(ch, buf); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		})
	}
}
