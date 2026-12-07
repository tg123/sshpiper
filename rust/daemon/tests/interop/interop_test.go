//go:build rustdaemon

package interop_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/tg123/sshpiper/libadmin"
	"github.com/tg123/sshpiper/libplugin"
	"golang.org/x/crypto/ssh"
)

type lockedBuffer struct {
	sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	return b.buffer.Write(p)
}

func (b *lockedBuffer) text() string {
	b.Lock()
	defer b.Unlock()
	return b.buffer.String()
}

func freeAddress(t testing.TB) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	return address
}

func startDaemon(t testing.TB, command *exec.Cmd, address string) *lockedBuffer {
	t.Helper()
	logs := new(lockedBuffer)
	command.Stderr = logs
	command.Stdout = logs
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	t.Cleanup(func() {
		var stopErr error
		if runtime.GOOS == "windows" {
			stopErr = command.Process.Kill()
		} else {
			stopErr = command.Process.Signal(syscall.SIGTERM)
		}
		if stopErr != nil && !errors.Is(stopErr, os.ErrProcessDone) {
			t.Errorf("stopping daemon: %v", stopErr)
		}
		select {
		case err := <-exited:
			if runtime.GOOS != "windows" && err != nil {
				t.Errorf("graceful daemon shutdown: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("daemon did not exit")
			command.Process.Kill()
		}
		if t.Failed() {
			t.Log(logs.text())
		}
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		connection, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			connection.Close()
			return logs
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not listen: %s", logs.text())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func daemonHostKey(t testing.TB) (ssh.Signer, string) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "host-key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: hostKey}), 0o600); err != nil {
		t.Fatal(err)
	}
	return key, keyPath
}

func TestRustDaemonUnchangedFixedPlugin(t *testing.T) {
	daemon := os.Getenv("SSHPIPERD_RUST_DAEMON")
	plugin := os.Getenv("SSHPIPERD_RUST_FIXED_PLUGIN")
	if daemon == "" || plugin == "" {
		t.Fatal("SSHPIPERD_RUST_DAEMON and SSHPIPERD_RUST_FIXED_PLUGIN must name built binaries")
	}
	key, keyPath := daemonHostKey(t)
	server := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if meta.User() != "testuser" || string(password) != "correct-password" {
				return nil, fmt.Errorf("wrong credentials")
			}
			return nil, nil
		},
		BannerCallback: func(ssh.ConnMetadata) string { return "upstream-banner\n" },
	}
	server.AddHostKey(key)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_, channels, requests, err := ssh.NewServerConn(connection, server)
				if err != nil {
					return
				}
				go func() {
					for request := range requests {
						request.Reply(request.Type == "opaque-request@test", request.Payload)
					}
				}()
				for incoming := range channels {
					channel, requests, err := incoming.Accept()
					if err != nil {
						continue
					}
					go func(kind string) {
						defer channel.Close()
						if kind == "opaque-channel@test" {
							go ssh.DiscardRequests(requests)
							io.Copy(channel, channel)
							return
						}
						env := make(map[string]string)
						for request := range requests {
							switch request.Type {
							case "env":
								var payload struct{ Name, Value string }
								if err := ssh.Unmarshal(request.Payload, &payload); err != nil {
									return
								}
								env[payload.Name] = payload.Value
								request.Reply(true, nil)
							case "exec":
								request.Reply(true, nil)
								fmt.Fprintf(channel, "rust-daemon:%s\n", env["RUST_TEST"])
								channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
								return
							case "shell":
								request.Reply(true, nil)
								io.Copy(channel, channel)
								return
							default:
								request.Reply(false, nil)
							}
						}
					}(incoming.ChannelType())
				}
			}()
		}
	}()
	temp := t.TempDir()
	address, adminAddress := freeAddress(t), freeAddress(t)
	_, port, _ := net.SplitHostPort(address)
	_, adminPort, _ := net.SplitHostPort(adminAddress)
	command := exec.Command(daemon, "--address", "127.0.0.1", "--port", port,
		"--server-key", keyPath, "--inject-env", "RUST_TEST=injected",
		"--allowed-downstream-keyexchange-algos", "curve25519-sha256@libssh.org",
		"--allowed-downstream-ciphers-algos", "aes128-gcm@openssh.com",
		"--allowed-downstream-macs-algos", "hmac-sha2-512",
		"--screen-recording-dir", filepath.Join(temp, "recordings"),
		"--admin-grpc-port", adminPort, "--admin-grpc-insecure",
		plugin, "--target", listener.Addr().String())
	command.Env = append(os.Environ(), "SSHPIPERD_PLUGIN_PATH="+filepath.Dir(plugin))
	logs := startDaemon(t, command, address)
	var banners []string
	clientConfig := &ssh.ClientConfig{
		User: "testuser", Auth: []ssh.AuthMethod{ssh.Password("wrong-password")},
		HostKeyCallback: ssh.FixedHostKey(key.PublicKey()), Timeout: 10 * time.Second,
		BannerCallback: func(message string) error { banners = append(banners, message); return nil },
		Config: ssh.Config{
			KeyExchanges:   []string{"curve25519-sha256@libssh.org"},
			Ciphers:        []string{"aes128-gcm@openssh.com"},
			RekeyThreshold: 1 << 20,
		},
	}
	if client, err := ssh.Dial("tcp", address, clientConfig); err == nil {
		client.Close()
		t.Fatal("wrong upstream password was accepted downstream")
	}
	if len(banners) == 0 {
		t.Fatal("upstream banner was lost on failed authentication")
	}
	clientConfig.Auth = []ssh.AuthMethod{ssh.Password("correct-password")}
	client, err := ssh.Dial("tcp", address, clientConfig)
	if err != nil {
		t.Fatalf("dial: %v\n%s", err, logs.text())
	}
	defer client.Close()
	reply, data, err := client.SendRequest("opaque-request@test", true, []byte("opaque payload"))
	if err != nil || !reply || string(data) != "opaque payload" {
		t.Fatalf("opaque global request: reply=%v data=%q err=%v", reply, data, err)
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.Setenv("LANG", "C"); err != nil {
		t.Fatal(err)
	}
	output, err := session.CombinedOutput("probe")
	session.Close()
	if err != nil || string(output) != "rust-daemon:injected\n" {
		t.Fatalf("exec: output=%q err=%v\n%s", output, err, logs.text())
	}
	channel, requests, err := client.OpenChannel("opaque-channel@test", []byte("opaque type-specific data"))
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(requests)
	payload := bytes.Repeat([]byte("full-duplex-opaque-data"), 1024*1024)
	written := make(chan error, 1)
	go func() {
		_, err := channel.Write(payload)
		if err == nil {
			err = channel.CloseWrite()
		}
		written <- err
	}()
	received := make(chan []byte, 1)
	go func() { data, _ := io.ReadAll(channel); received <- data }()
	select {
	case data := <-received:
		if !bytes.Equal(data, payload) {
			t.Fatalf("opaque channel payload mismatch: got %d bytes, want %d", len(data), len(payload))
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("opaque channel transfer deadlocked\n%s", logs.text())
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	channel.Close()
	adminClient, err := libadmin.NewClient(adminAddress, libadmin.DialOptions{Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer adminClient.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sessions, err := adminClient.ListSessions(ctx)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("admin sessions: count=%d err=%v", len(sessions), err)
	}
	if sessions[0].DownstreamUser != "testuser" {
		t.Fatalf("wrong admin username: %q", sessions[0].DownstreamUser)
	}
	killed, err := adminClient.KillSession(ctx, sessions[0].Id)
	if err != nil || !killed {
		t.Fatalf("kill session: killed=%v err=%v", killed, err)
	}
	var casts []string
	filepath.WalkDir(filepath.Join(temp, "recordings"), func(path string, entry os.DirEntry, err error) error {
		if err == nil && filepath.Ext(path) == ".cast" {
			casts = append(casts, path)
		}
		return err
	})
	if len(casts) != 1 {
		t.Fatalf("expected one recording, got %s", strconv.Itoa(len(casts)))
	}
	recording, err := os.ReadFile(casts[0])
	if err != nil || !bytes.Contains(recording, []byte("rust-daemon:injected")) {
		t.Fatalf("recording missing session output: err=%v data=%s", err, recording)
	}
	var header struct{ Env map[string]string }
	if err := json.Unmarshal(bytes.SplitN(recording, []byte("\n"), 2)[0], &header); err != nil || len(header.Env) != 1 || header.Env["LANG"] != "C" {
		t.Fatalf("recording must contain the client's environment, not daemon-injected values: %v, %v", header.Env, err)
	}
}

func TestRustDaemonKillDuringStartNotice(t *testing.T) {
	key, keyPath := daemonHostKey(t)
	server := &ssh.ServerConfig{NoClientAuth: true}
	server.AddHostKey(key)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	upstreamClosed := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		upstream, _, _, err := ssh.NewServerConn(conn, server)
		if err == nil {
			upstream.Wait()
			close(upstreamClosed)
		}
	}()

	// Neither lifecycle callback should have to return for the kill to take effect.
	started, ended, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(release)
	plugin := servePlugin(t, libplugin.SshPiperPluginConfig{
		NoClientAuthCallback: func(libplugin.ConnMetadata) (*libplugin.Upstream, error) {
			return &libplugin.Upstream{Uri: "tcp://" + listener.Addr().String()}, nil
		},
		PipeStartCallback: func(libplugin.ConnMetadata) {
			close(started)
			<-release
		},
		PipeErrorCallback: func(libplugin.ConnMetadata, error) {
			close(ended)
			<-release
		},
	})
	address, adminAddress := freeAddress(t), freeAddress(t)
	_, port, _ := net.SplitHostPort(address)
	_, adminPort, _ := net.SplitHostPort(adminAddress)
	args := append([]string{
		"--address", "127.0.0.1", "--port", port, "--server-key", keyPath,
		"--login-grace-time", "10s", "--admin-grpc-port", adminPort, "--admin-grpc-insecure",
	}, plugin...)
	startDaemon(t, exec.Command(os.Getenv("SSHPIPERD_RUST_DAEMON"), args...), address)
	client, err := ssh.Dial("tcp", address, &ssh.ClientConfig{
		User: "testuser", HostKeyCallback: ssh.FixedHostKey(key.PublicKey()), Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	downstreamClosed := make(chan struct{})
	go func() {
		client.Wait()
		close(downstreamClosed)
	}()
	admin, err := libadmin.NewClient(adminAddress, libadmin.DialOptions{Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	wait := func(signal <-chan struct{}, description string) {
		t.Helper()
		select {
		case <-signal:
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", description)
		}
	}
	wait(started, "PipeStartNotice")
	sessions, err := admin.ListSessions(ctx)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("admin sessions during PipeStartNotice: count=%d err=%v", len(sessions), err)
	}
	killed, err := admin.KillSession(ctx, sessions[0].Id)
	if err != nil || !killed {
		t.Fatalf("kill session: killed=%v err=%v", killed, err)
	}
	wait(downstreamClosed, "downstream disconnect")
	wait(upstreamClosed, "upstream disconnect")
	wait(ended, "PipeErrorNotice")
	sessions, err = admin.ListSessions(ctx)
	if err != nil || len(sessions) != 0 {
		t.Fatalf("admin sessions after kill: count=%d err=%v", len(sessions), err)
	}
}
