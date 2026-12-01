//go:build rustdaemon

package interop_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tg123/sshpiper/libplugin"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"google.golang.org/grpc"
)

func servePlugin(t *testing.T, config libplugin.SshPiperPluginConfig) []string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	plugin, err := libplugin.NewFromGrpc(config, server, listener)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- plugin.Serve() }()
	t.Cleanup(func() {
		server.Stop()
		listener.Close()
		if err := <-stopped; err != nil {
			t.Errorf("plugin shutdown: %v", err)
		}
	})
	return []string{"grpc", "--endpoint", listener.Addr().String(), "--insecure"}
}

func TestRustDaemonUpstreamSignatureNegotiation(t *testing.T) {
	daemon := os.Getenv("SSHPIPERD_RUST_DAEMON")
	if daemon == "" {
		t.Fatal("SSHPIPERD_RUST_DAEMON must name a built binary")
	}
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	hostPEM, err := ssh.MarshalPrivateKey(hostPrivate, "")
	if err != nil {
		t.Fatal(err)
	}
	hostCertificate := &ssh.Certificate{
		Key: host.PublicKey(), CertType: ssh.HostCert,
		ValidPrincipals: []string{"127.0.0.1"}, ValidBefore: ssh.CertTimeInfinity,
	}
	if err := hostCertificate.SignCert(rand.Reader, host); err != nil {
		t.Fatal(err)
	}
	certifiedHost, err := ssh.NewCertSigner(hostCertificate, host)
	if err != nil {
		t.Fatal(err)
	}
	hostChecker := &ssh.CertChecker{
		IsHostAuthority: func(authority ssh.PublicKey, _ string) bool {
			return bytes.Equal(authority.Marshal(), host.PublicKey().Marshal())
		},
	}
	rsaPrivate, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mappingKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaPrivate)})
	for _, scenario := range []string{
		"sha256-only", "sha512-only", "rejected-key", "connection-failure", "publickey-chain", "unsigned-offer",
		"remote-rsa-sha256", "remote-rsa-sha512", "remote-p256", "remote-p384", "remote-p521",
	} {
		t.Run(scenario, func(t *testing.T) {
			remote := strings.HasPrefix(scenario, "remote-")
			var signingKey crypto.Signer = rsaPrivate
			if curve := map[string]elliptic.Curve{
				"remote-p256": elliptic.P256(), "remote-p384": elliptic.P384(), "remote-p521": elliptic.P521(),
			}[scenario]; curve != nil {
				var err error
				signingKey, err = ecdsa.GenerateKey(curve, rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			upstreamSigner, err := ssh.NewSignerFromKey(signingKey)
			if err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { listener.Close() })
			upstreamAddress := listener.Addr().String()
			var connections atomic.Int32
			signatureAlgorithm := upstreamSigner.PublicKey().Type()
			if signatureAlgorithm == ssh.KeyAlgoRSA {
				signatureAlgorithm = ssh.KeyAlgoRSASHA256
			}
			if scenario == "sha512-only" || scenario == "remote-rsa-sha512" {
				signatureAlgorithm = ssh.KeyAlgoRSASHA512
			}
			server := &ssh.ServerConfig{
				Config:                  ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
				PublicKeyAuthAlgorithms: []string{signatureAlgorithm},
				PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					if scenario == "rejected-key" || meta.User() != "mapped-user" || !bytes.Equal(key.Marshal(), upstreamSigner.PublicKey().Marshal()) {
						return nil, fmt.Errorf("key rejected")
					}
					return nil, nil
				},
			}
			server.AddHostKey(certifiedHost)
			if scenario == "connection-failure" {
				listener.Close()
			} else {
				go func() {
					for {
						connection, err := listener.Accept()
						if err != nil {
							return
						}
						connections.Add(1)
						go func() {
							defer connection.Close()
							_, channels, requests, err := ssh.NewServerConn(connection, server)
							if err != nil {
								return
							}
							go ssh.DiscardRequests(requests)
							for channel := range channels {
								channel.Reject(ssh.UnknownChannelType, "no channels")
							}
						}()
					}
				}()
			}
			type notice struct {
				method  string
				allowed []string
			}
			notices := make(chan notice, 8)
			var offers, passwords, signerCalls atomic.Int32
			chained := scenario == "publickey-chain" || scenario == "unsigned-offer"
			passwordPlugin := servePlugin(t, libplugin.SshPiperPluginConfig{
				PasswordCallback: func(meta libplugin.ConnMetadata, password []byte) (*libplugin.Upstream, error) {
					passwords.Add(1)
					if string(password) != "downstream-password" || (chained && meta.GetMeta("verified-key") != "yes") {
						return nil, fmt.Errorf("wrong password or missing chain metadata")
					}
					upstream := &libplugin.Upstream{
						Uri:            "tcp://" + upstreamAddress,
						UserName:       "mapped-user",
						KnownHostsData: []byte("@cert-authority " + knownhosts.Line([]string{upstreamAddress}, host.PublicKey()) + "\n"),
						Auth: &libplugin.Upstream_PrivateKey{
							PrivateKey: &libplugin.UpstreamPrivateKeyAuth{PrivateKey: mappingKey},
						},
					}
					if remote {
						upstream.Auth = libplugin.CreateRemoteSignerAuth("mapping-key")
					}
					return upstream, nil
				},
				GrpcRemoteSignerFactory: func(metadata string) (crypto.Signer, error) {
					if !remote || metadata != "mapping-key" {
						return nil, fmt.Errorf("unexpected remote signer request")
					}
					signerCalls.Add(1)
					return signingKey, nil
				},
				UpstreamAuthFailureCallback: func(_ libplugin.ConnMetadata, method string, _ error, allowed []string) {
					notices <- notice{method, slices.Clone(allowed)}
				},
			})
			pluginArgs := passwordPlugin
			var auth []ssh.AuthMethod
			if chained {
				keyPlugin := servePlugin(t, libplugin.SshPiperPluginConfig{
					PublicKeyCallback: func(_ libplugin.ConnMetadata, key []byte) (*libplugin.Upstream, error) {
						offers.Add(1)
						if !bytes.Equal(key, host.PublicKey().Marshal()) {
							return nil, fmt.Errorf("unexpected downstream key")
						}
						return &libplugin.Upstream{
							Auth: &libplugin.Upstream_NextPlugin{
								NextPlugin: &libplugin.UpstreamNextPluginAuth{Meta: map[string]string{"verified-key": "yes"}},
							},
						}, nil
					},
				})
				pluginArgs = append(append(keyPlugin, "--"), passwordPlugin...)
				signer := host
				if scenario == "unsigned-offer" {
					signer = unsignedSigner{host}
				}
				auth = append(auth, ssh.PublicKeys(signer))
			}
			auth = append(auth, ssh.Password("downstream-password"))
			temp := t.TempDir()
			keyPath := filepath.Join(temp, "host-key")
			if err := os.WriteFile(keyPath, pem.EncodeToMemory(hostPEM), 0o600); err != nil {
				t.Fatal(err)
			}
			address := freeAddress(t)
			_, port, _ := net.SplitHostPort(address)
			args := append([]string{
				"--address", "127.0.0.1", "--port", port, "--server-key", keyPath,
				"--server-cert-data", base64.StdEncoding.EncodeToString(ssh.MarshalAuthorizedKey(hostCertificate)),
			}, pluginArgs...)
			startDaemon(t, exec.Command(daemon, args...), address)
			client, err := ssh.Dial("tcp", address, &ssh.ClientConfig{
				User: "downstream-user", Auth: auth,
				Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
				HostKeyCallback: hostChecker.CheckHostKey, Timeout: 10 * time.Second,
			})
			wantSuccess := scenario != "rejected-key" && scenario != "connection-failure" && scenario != "unsigned-offer"
			if client != nil {
				client.Close()
			}
			if (err == nil) != wantSuccess {
				t.Fatalf("authentication: err=%v, want success=%v", err, wantSuccess)
			}
			if scenario == "rejected-key" {
				select {
				case notice := <-notices:
					if notice.method != "publickey" || !slices.Equal(notice.allowed, []string{"publickey"}) {
						t.Fatalf("incorrect upstream failure metadata: %+v", notice)
					}
				default:
					t.Fatal("missing upstream authentication failure notice")
				}
			}
			if len(notices) != 0 {
				t.Fatal("unexpected upstream authentication failure notice")
			}
			if remote && signerCalls.Load() != 2 {
				t.Fatalf("expected public-key and signature RPCs, got %d", signerCalls.Load())
			}
			if chained && offers.Load() != 1 {
				t.Fatalf("unsigned and signed requests must reuse selection: got %d callbacks", offers.Load())
			}
			if scenario == "unsigned-offer" && (connections.Load() != 0 || passwords.Load() != 0) {
				t.Fatalf("unsigned offer advanced authentication: %d upstream connections, %d password callbacks", connections.Load(), passwords.Load())
			}
		})
	}
}

type unsignedSigner struct{ ssh.Signer }

func (unsignedSigner) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	return nil, fmt.Errorf("intentional unsigned-offer regression")
}

func TestRustDaemonChainedBannerFallback(t *testing.T) {
	daemon := os.Getenv("SSHPIPERD_RUST_DAEMON")
	if daemon == "" {
		t.Fatal("SSHPIPERD_RUST_DAEMON must name a built binary")
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	hostPEM, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		first       bool
		second      bool
		emptyPlugin bool
		text        string
		file        string
		want        []string
	}{
		{name: "daemon-at-each-stage", text: "daemon", want: []string{"daemon", "daemon"}},
		{name: "plugin-then-daemon", first: true, text: "daemon", want: []string{"first-plugin", "daemon"}},
		{name: "daemon-then-plugin", second: true, text: "daemon", want: []string{"daemon", "second-plugin"}},
		{name: "empty-plugin-overrides-daemon", first: true, emptyPlugin: true, text: "daemon", want: []string{"daemon"}},
		{name: "plugins-override-file", first: true, second: true, text: "daemon", file: "present", want: []string{"first-plugin", "second-plugin"}},
		{name: "file-overrides-text", text: "daemon", file: "present", want: []string{"file-banner", "file-banner"}},
		{name: "empty-file-overrides-text", text: "daemon", file: "empty"},
		{name: "missing-file-falls-back-to-text", text: "daemon", file: "missing", want: []string{"daemon", "daemon"}},
		{name: "no-banners"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			firstConfig := libplugin.SshPiperPluginConfig{
				PublicKeyCallback: func(_ libplugin.ConnMetadata, public []byte) (*libplugin.Upstream, error) {
					if !bytes.Equal(public, key.PublicKey().Marshal()) {
						return nil, fmt.Errorf("unexpected key")
					}
					return &libplugin.Upstream{Auth: &libplugin.Upstream_NextPlugin{
						NextPlugin: &libplugin.UpstreamNextPluginAuth{Meta: map[string]string{"stage": "second"}},
					}}, nil
				},
			}
			var passwords atomic.Int32
			secondConfig := libplugin.SshPiperPluginConfig{
				PasswordCallback: func(meta libplugin.ConnMetadata, _ []byte) (*libplugin.Upstream, error) {
					if meta.GetMeta("stage") != "second" {
						return nil, fmt.Errorf("chain metadata missing")
					}
					passwords.Add(1)
					return nil, fmt.Errorf("intentional rejection after banners")
				},
			}
			if tc.first {
				firstConfig.BannerCallback = func(libplugin.ConnMetadata) string {
					if tc.emptyPlugin {
						return ""
					}
					return "first-plugin"
				}
			}
			if tc.second {
				secondConfig.BannerCallback = func(libplugin.ConnMetadata) string { return "second-plugin" }
			}
			temp := t.TempDir()
			keyPath := filepath.Join(temp, "host-key")
			if err := os.WriteFile(keyPath, pem.EncodeToMemory(hostPEM), 0o600); err != nil {
				t.Fatal(err)
			}
			address := freeAddress(t)
			_, port, _ := net.SplitHostPort(address)
			args := []string{"--address", "127.0.0.1", "--port", port, "--server-key", keyPath}
			if tc.text != "" {
				args = append(args, "--banner-text", tc.text)
			}
			if tc.file != "" {
				bannerPath := filepath.Join(temp, "banner")
				if tc.file != "missing" {
					message := "file-banner"
					if tc.file == "empty" {
						message = ""
					}
					if err := os.WriteFile(bannerPath, []byte(message), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				args = append(args, "--banner-file", bannerPath)
			}
			args = append(args, servePlugin(t, firstConfig)...)
			args = append(args, "--")
			args = append(args, servePlugin(t, secondConfig)...)
			logs := startDaemon(t, exec.Command(daemon, args...), address)
			var banners []string
			client, err := ssh.Dial("tcp", address, &ssh.ClientConfig{
				User: "user", Auth: []ssh.AuthMethod{ssh.PublicKeys(key), ssh.Password("password")},
				HostKeyCallback: ssh.FixedHostKey(key.PublicKey()), Timeout: 10 * time.Second,
				BannerCallback: func(message string) error { banners = append(banners, message); return nil },
			})
			if client != nil {
				client.Close()
			}
			if err == nil || passwords.Load() != 1 {
				t.Fatalf("expected rejection at second plugin: err=%v password calls=%d\n%s", err, passwords.Load(), logs.text())
			}
			if !slices.Equal(banners, tc.want) {
				t.Fatalf("banners=%q, want %q", banners, tc.want)
			}
		})
	}
}
