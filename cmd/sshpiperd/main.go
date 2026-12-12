package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/tg123/sshpiper/cmd/internal/slogutil"
	"github.com/tg123/sshpiper/cmd/sshpiperd/internal/admin"
	"github.com/tg123/sshpiper/cmd/sshpiperd/internal/plugin"
	"github.com/urfave/cli/v2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// loadAdminTLSConfig builds the *tls.Config for the admin gRPC listener.
// When caCert is non-empty, mutual TLS is enforced and the supplied CA is
// used to verify presented client certificates.
func loadAdminTLSConfig(certFile, keyFile, caCert string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server keypair: %w", err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if caCert != "" {
		ca, err := os.ReadFile(caCert)
		if err != nil {
			return nil, fmt.Errorf("read client CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, fmt.Errorf("invalid client CA in %s", caCert)
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

var mainver string = "(devel)"

func version() string {
	v := mainver

	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return v
	}

	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			v = fmt.Sprintf("%v, %v", v, s.Value[:9])
		case "vcs.time":
			v = fmt.Sprintf("%v, %v", v, s.Value)
		}
	}

	v = fmt.Sprintf("%v, %v", v, bi.GoVersion)

	return v
}

func splitByDash(args []string) ([]string, []string) {
	for i, arg := range args {
		if arg == "--" {
			return args[:i], args[i+1:]
		}
	}

	return args, nil
}

func createCmdPlugin(args []string) (*plugin.CmdPlugin, error) {
	exe := args[0]

	cmd := exec.Command(exe)
	cmd.Args = args
	setPdeathsig(cmd)

	slog.Info("starting child process plugin", "exe", exe, "argCount", len(cmd.Args))
	slog.Debug("child process plugin args", "args", cmd.Args)

	p, err := plugin.DialCmd(cmd)
	if err != nil {
		return nil, err
	}

	if err := addProcessToJob(cmd); err != nil {
		return nil, err
	}

	p.Name = exe

	return p, nil
}

func isValidLogFormat(logFormat string) bool {
	validFormats := []string{"text", "json"}
	return slices.Contains(validFormats, logFormat)
}

func main() {
	app := &cli.App{
		Name:        "sshpiperd",
		Usage:       "the missing reverse proxy for ssh scp",
		UsageText:   "sshpiperd [options] <plugin1> [plugin options] [-- [plugin2] [plugin options] [-- ...]]",
		Description: "sshpiperd works as a proxy-like ware, and route connections by username, src ip , etc.\nhttps://github.com/tg123/sshpiper",
		Version:     version(),
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "address",
				Aliases: []string{"l"},
				Value:   "0.0.0.0",
				Usage:   "listening address",
				EnvVars: []string{"SSHPIPERD_ADDRESS"},
			},
			&cli.IntFlag{
				Name:    "port",
				Aliases: []string{"p"},
				Value:   2222,
				Usage:   "listening port",
				EnvVars: []string{"SSHPIPERD_PORT"},
			},
			&cli.StringFlag{
				Name:    "server-key",
				Aliases: []string{"i"},
				Usage:   "load only these server key files (supports a wildcard), instead of the default host keys",
				EnvVars: []string{"SSHPIPERD_SERVER_KEY"},
			},
			&cli.StringFlag{
				Name:    "server-key-dir",
				Value:   "/etc/ssh",
				Usage:   "directory for managed host keys (ECDSA P-384 and hybrid ML-DSA/Ed25519 by default)",
				EnvVars: []string{"SSHPIPERD_SERVER_KEY_DIR"},
			},
			&cli.StringSliceFlag{
				Name:        "default-host-key-algos",
				Usage:       "managed host key algorithms to offer downstream clients (repeatable or comma-separated)",
				DefaultText: "ssh-mldsa44-ed25519,ecdsa-sha2-nistp384",
				EnvVars:     []string{"SSHPIPERD_DEFAULT_HOST_KEY_ALGOS"},
			},
			&cli.StringFlag{
				Name:    "server-key-data",
				Usage:   "server key in base64 format, server-key, server-key-generate-mode will be ignored if set",
				EnvVars: []string{"SSHPIPERD_SERVER_KEY_DATA"},
			},
			&cli.StringFlag{
				Name:    "server-cert",
				Usage:   "server certificate files, support wildcard, matched to keys by fingerprint",
				EnvVars: []string{"SSHPIPERD_SERVER_CERT"},
			},
			&cli.StringFlag{
				Name:    "server-cert-data",
				Usage:   "server certificate in base64 format, server-cert will be ignored if set",
				EnvVars: []string{"SSHPIPERD_SERVER_CERT_DATA"},
			},
			&cli.StringFlag{
				Name:        "server-key-generate-mode",
				Usage:       "server key generation mode: disable, notexist, or always",
				DefaultText: "notexist for the default key pair; disable for explicit key or certificate configurations",
				EnvVars:     []string{"SSHPIPERD_SERVER_KEY_GENERATE_MODE"},
			},
			&cli.StringFlag{
				Name:        "server-key-generate-type",
				Usage:       "comma-separated host key types to generate: ecdsa (ecdsa-sha2-nistp384), ssh-mldsa44-ed25519; an explicit key file takes one type",
				DefaultText: "ecdsa,ssh-mldsa44-ed25519 for the default keys; ecdsa for an explicit key file",
				EnvVars:     []string{"SSHPIPERD_SERVER_KEY_GENERATE_TYPE"},
			},
			&cli.DurationFlag{
				Name:    "login-grace-time",
				Value:   30 * time.Second,
				Usage:   "sshpiperd forcely close the connection after this time if the pipe has not successfully established",
				EnvVars: []string{"SSHPIPERD_LOGIN_GRACE_TIME"},
			},
			&cli.StringFlag{
				Name:    "log-level",
				Value:   "info",
				Usage:   "log level, one of: debug, info, warn, error",
				EnvVars: []string{"SSHPIPERD_LOG_LEVEL"},
			},
			&cli.StringFlag{
				Name:    "log-format",
				Value:   "text",
				Usage:   "log format, one of: text, json",
				EnvVars: []string{"SSHPIPERD_LOG_FORMAT"},
			},
			&cli.StringFlag{
				Name:    "screen-recording-dir",
				Value:   "",
				Usage:   "the directory to save screen recording files",
				EnvVars: []string{"SSHPIPERD_SCREEN_RECORDING_DIR"},
			},
			&cli.StringFlag{
				Name:    "screen-recording-format",
				Value:   "asciicast",
				Usage:   "the format of screen recording files, one of: typescript (https://linux.die.net/man/1/script), asciicast (https://docs.asciinema.org/manual/asciicast/v2)",
				EnvVars: []string{"SSHPIPERD_SCREEN_RECORDING_FORMAT"},
			},
			&cli.BoolFlag{
				Name:    "username-as-recorddir",
				Value:   false,
				Usage:   "use the username as the directory name for saving screen recording files",
				EnvVars: []string{"SSHPIPERD_USERNAME_AS_RECORDDIR"},
			},
			&cli.StringFlag{
				Name:    "banner-text",
				Value:   "",
				Usage:   "display a banner before authentication, would be ignored if banner file was set",
				EnvVars: []string{"SSHPIPERD_BANNERTEXT"},
			},
			&cli.StringFlag{
				Name:    "banner-file",
				Value:   "",
				Usage:   "display a banner from file before authentication",
				EnvVars: []string{"SSHPIPERD_BANNERFILE"},
			},
			&cli.StringFlag{
				Name:    "upstream-banner-mode",
				Value:   "passthrough",
				Usage:   "upstream banner mode, allowed values: 'passthrough' (pass the banner from upstream to downstream), 'ignore' (ignore the banner from upstream), 'dedup' (deduplicate the banner from upstream, only pass same banner once to downstream), 'first-only' (only pass the first banner from upstream to downstream)",
				EnvVars: []string{"SSHPIPERD_UPSTREAM_BANNER_MODE"},
			},
			&cli.BoolFlag{
				Name:    "drop-hostkeys-message",
				Value:   false,
				Usage:   "filter out hostkeys-00@openssh.com which cause client side warnings",
				EnvVars: []string{"SSHPIPERD_DROP_HOSTKEYS_MESSAGE"},
			},
			&cli.BoolFlag{
				Name:    "reply-ping",
				Value:   true,
				Usage:   "reply to ping@openssh instead of passing it to upstream, this is useful for old sshd which doesn't support ping@openssh",
				EnvVars: []string{"SSHPIPERD_REPLY_PING"},
			},
			&cli.BoolFlag{
				Name:    "disable-local-forwarding",
				Value:   false,
				Usage:   "reject local and dynamic port forwarding requests from downstream clients (ssh -L and ssh -D)",
				EnvVars: []string{"SSHPIPERD_DISABLE_LOCAL_FORWARDING"},
			},
			&cli.BoolFlag{
				Name:    "disable-remote-forwarding",
				Value:   false,
				Usage:   "reject remote port forwarding requests from downstream clients (ssh -R)",
				EnvVars: []string{"SSHPIPERD_DISABLE_REMOTE_FORWARDING"},
			},
			&cli.StringSliceFlag{
				Name:    "allowed-channel-types",
				Usage:   "only allow these downstream channel open types (e.g. session), reject all others; mutually exclusive with --denied-channel-types",
				EnvVars: []string{"SSHPIPERD_ALLOWED_CHANNEL_TYPES"},
			},
			&cli.StringSliceFlag{
				Name:    "denied-channel-types",
				Usage:   "reject these downstream channel open types (e.g. x11), allow all others; mutually exclusive with --allowed-channel-types",
				EnvVars: []string{"SSHPIPERD_DENIED_CHANNEL_TYPES"},
			},
			&cli.StringSliceFlag{
				Name:    "allowed-global-requests",
				Usage:   "only allow these downstream global request types (e.g. keepalive@openssh.com), reject all others; mutually exclusive with --denied-global-requests",
				EnvVars: []string{"SSHPIPERD_ALLOWED_GLOBAL_REQUESTS"},
			},
			&cli.StringSliceFlag{
				Name:    "denied-global-requests",
				Usage:   "reject these downstream global request types (e.g. tcpip-forward), allow all others; mutually exclusive with --allowed-global-requests",
				EnvVars: []string{"SSHPIPERD_DENIED_GLOBAL_REQUESTS"},
			},
			&cli.StringSliceFlag{
				Name:    "allowed-proxy-addresses",
				Value:   cli.NewStringSlice(),
				Usage:   "allowed proxy addresses, only connections from these ip ranges are allowed to send a proxy header based on the PROXY protocol, empty will disable the PROXY protocol support",
				EnvVars: []string{"SSHPIPERD_ALLOWED_PROXY_ADDRESSES"},
			},
			&cli.StringSliceFlag{
				Name:    "inject-env",
				Value:   cli.NewStringSlice(),
				Usage:   "extra KEY=VALUE pairs to inject as SSH env channel-requests into every upstream session (repeatable, comma-separated also accepted via the env var); merged with plugin-provided Upstream.env (plugin wins on key collisions). The upstream sshd must list each key in AcceptEnv.",
				EnvVars: []string{"SSHPIPERD_INJECT_ENV"},
			},
			&cli.DurationFlag{
				Name:    "proxy-read-header-timeout",
				Value:   200 * time.Millisecond,
				Usage:   "timeout for reading the PROXY protocol header, only used when --allowed-proxy-addresses is set",
				EnvVars: []string{"SSHPIPERD_PROXY_READ_HEADER_TIMEOUT"},
			},
			&cli.StringSliceFlag{
				Name:    "allowed-downstream-keyexchange-algos",
				Value:   cli.NewStringSlice(),
				Usage:   "allowed key exchange algorithms for downstream connections, empty will allow default algorithms",
				EnvVars: []string{"SSHPIPERD_ALLOWED_DOWNSTREAM_KEYEXCHANGE_ALGOS"},
			},
			&cli.StringSliceFlag{
				Name:    "allowed-downstream-ciphers-algos",
				Value:   cli.NewStringSlice(),
				Usage:   "allowed ciphers algorithms for downstream connections, empty will allow default algorithms",
				EnvVars: []string{"SSHPIPERD_ALLOWED_DOWNSTREAM_CIPHERS_ALGOS"},
			},
			&cli.StringSliceFlag{
				Name:    "allowed-downstream-macs-algos",
				Value:   cli.NewStringSlice(),
				Usage:   "allowed macs algorithms for downstream connections, empty will allow default algorithms",
				EnvVars: []string{"SSHPIPERD_ALLOWED_DOWNSTREAM_MACS_ALGOS"},
			},
			&cli.StringSliceFlag{
				Name:    "allowed-downstream-pubkey-algos",
				Value:   cli.NewStringSlice(),
				Usage:   "allowed public key algorithms for downstream connections, empty will allow default algorithms",
				EnvVars: []string{"SSHPIPERD_ALLOWED_DOWNSTREAM_PUBKEY_ALGOS"},
			},
			&cli.StringFlag{
				Name:    "admin-grpc-address",
				Value:   "127.0.0.1",
				Usage:   "listening address for the admin gRPC API (used by sshpiperd-webadmin); ignored unless --admin-grpc-port is non-zero",
				EnvVars: []string{"SSHPIPERD_ADMIN_GRPC_ADDRESS"},
			},
			&cli.IntFlag{
				Name:    "admin-grpc-port",
				Value:   0,
				Usage:   "listening port for the admin gRPC API. When 0 (the default) the admin API is disabled",
				EnvVars: []string{"SSHPIPERD_ADMIN_GRPC_PORT"},
			},
			&cli.StringFlag{
				Name:    "admin-grpc-id",
				Value:   "",
				Usage:   "stable identifier reported by the admin gRPC ServerInfo RPC; defaults to hostname/ssh-listen-address",
				EnvVars: []string{"SSHPIPERD_ADMIN_GRPC_ID"},
			},
			&cli.BoolFlag{
				Name:    "admin-grpc-insecure",
				Value:   false,
				Usage:   "disable TLS on the admin gRPC API. Only safe on a trusted local network or behind a reverse proxy. When false (the default), --admin-grpc-tls-cert and --admin-grpc-tls-key are required",
				EnvVars: []string{"SSHPIPERD_ADMIN_GRPC_INSECURE"},
			},
			&cli.StringFlag{
				Name:    "admin-grpc-tls-cert",
				Value:   "",
				Usage:   "server certificate (PEM) for the admin gRPC API; required unless --admin-grpc-insecure",
				EnvVars: []string{"SSHPIPERD_ADMIN_GRPC_TLS_CERT"},
			},
			&cli.StringFlag{
				Name:    "admin-grpc-tls-key",
				Value:   "",
				Usage:   "server private key (PEM) for the admin gRPC API; required unless --admin-grpc-insecure",
				EnvVars: []string{"SSHPIPERD_ADMIN_GRPC_TLS_KEY"},
			},
			&cli.StringFlag{
				Name:    "admin-grpc-tls-cacert",
				Value:   "",
				Usage:   "CA certificate (PEM) used to verify admin gRPC clients. When set, mutual TLS is required and clients must present a certificate signed by this CA",
				EnvVars: []string{"SSHPIPERD_ADMIN_GRPC_TLS_CACERT"},
			},
			&cli.StringFlag{
				Name:    "pprof-listen-address",
				Value:   "",
				Usage:   "if non-empty, expose net/http/pprof handlers on this address (e.g. 127.0.0.1:6060) for profiling. Off by default; only safe on a trusted local network",
				EnvVars: []string{"SSHPIPERD_PPROF_LISTEN_ADDRESS"},
			},
		},
		Action: func(ctx *cli.Context) error {
			level, err := slogutil.ParseLevel(ctx.String("log-level"))
			if err != nil {
				slog.Warn("unknown log level, falling back to info", "logLevel", ctx.String("log-level"), "error", err)
			}

			logFormat := ctx.String("log-format")
			if !isValidLogFormat(logFormat) {
				return fmt.Errorf("not a valid log-format: %v", logFormat)
			}
			handlerOptions := &slog.HandlerOptions{Level: level}
			if logFormat == "json" {
				slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, handlerOptions)))
			} else {
				slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, handlerOptions)))
			}

			slog.Info("starting sshpiperd", "version", version())

			if addr := ctx.String("pprof-listen-address"); addr != "" {
				if err := startPprofServer(addr); err != nil {
					return fmt.Errorf("start pprof listener: %w", err)
				}
				slog.Info("pprof handlers enabled", "address", addr)
			}

			d, err := newDaemon(ctx)
			if err != nil {
				return err
			}

			quit := make(chan error)

			allowedproxyaddresses := ctx.StringSlice("allowed-proxy-addresses")

			if len(allowedproxyaddresses) > 0 {
				proxypolicy, err := proxyproto.ConnLaxWhiteListPolicy(allowedproxyaddresses)
				if err != nil {
					return err
				}

				d.lis = &proxyproto.Listener{
					Listener:          d.lis,
					ConnPolicy:        proxypolicy,
					ReadHeaderTimeout: ctx.Duration("proxy-read-header-timeout"),
				}
			}

			var plugins []*plugin.GrpcPlugin

			args := ctx.Args().Slice()

			// If no command-line arguments are provided, fall back to the PLUGIN environment variable.
			if len(args) == 0 {
				pluginEnv := os.Getenv("PLUGIN")
				if pluginEnv != "" {

					exePath, err := os.Executable()
					exeDir := ""
					if err == nil {
						exeDir = fmt.Sprintf("%s/", filepath.Dir(exePath))
					}

					pluginDirs := []string{
						filepath.Join(exeDir, "plugins"),
						os.Getenv("SSHPIPERD_PLUGIN_PATH"),
					}

					found := false

					for _, dir := range pluginDirs {
						if dir == "" {
							continue
						}

						pluginexe := filepath.Join(dir, pluginEnv)
						if _, err := os.Stat(pluginexe); err == nil {
							args = append(args, pluginexe)
							found = true
							break
						}
					}

					if !found {
						if path, err := exec.LookPath(pluginEnv); err == nil {
							args = append(args, path)
						}
					}
				}
			}

			remain := args

			for len(remain) > 0 {

				args, remain = splitByDash(remain)

				if len(args) <= 0 {
					continue
				}

				var p *plugin.GrpcPlugin

				switch args[0] {
				case "grpc":
					slog.Info("starting net grpc plugin")

					grpcplugin, err := createNetGrpcPlugin(args)
					if err != nil {
						return err
					}

					p = grpcplugin

				default:
					cmdplugin, err := createCmdPlugin(args)
					if err != nil {
						return err
					}

					go func() {
						quit <- <-cmdplugin.Quit
					}()

					p = &cmdplugin.GrpcPlugin
				}

				go func() {
					if err := p.RecvLogs(os.Stderr, level.String()); err != nil {
						slog.Error("plugin recv logs error", "plugin", p.Name, "error", err)
					}
				}()

				plugins = append(plugins, p)
			}

			if err := d.install(plugins...); err != nil {
				return err
			}

			d.recorddir = ctx.String("screen-recording-dir")
			d.recordfmt = ctx.String("screen-recording-format")
			d.usernameAsRecorddir = ctx.Bool("username-as-recorddir")
			d.filterHostkeysReqeust = ctx.Bool("drop-hostkeys-message")
			d.replyPing = ctx.Bool("reply-ping")
			// --disable-local-forwarding / --disable-remote-forwarding are
			// sugar over the channel/global request policies: they simply
			// deny the corresponding types, so all rejections share the
			// same code path.
			var deniedChannels, deniedGlobalRequests []string
			if ctx.Bool("disable-local-forwarding") {
				deniedChannels = localForwardChannelTypes
			}
			if ctx.Bool("disable-remote-forwarding") {
				deniedGlobalRequests = remoteForwardRequestTypes
			}

			d.channelPolicy, err = newTypePolicy("channel-types", ctx.StringSlice("allowed-channel-types"), ctx.StringSlice("denied-channel-types"), deniedChannels)
			if err != nil {
				return err
			}

			d.globalRequestPolicy, err = newTypePolicy("global-requests", ctx.StringSlice("allowed-global-requests"), ctx.StringSlice("denied-global-requests"), deniedGlobalRequests)
			if err != nil {
				return err
			}

			if raw := ctx.StringSlice("inject-env"); len(raw) > 0 {
				d.injectEnv = make(map[string]string, len(raw))
				for _, kv := range raw {
					k, v, ok := strings.Cut(kv, "=")
					if !ok || k == "" {
						return fmt.Errorf("invalid --inject-env %q: expected KEY=VALUE", kv)
					}
					d.injectEnv[k] = v
				}
			}

			if d.recordfmt != "typescript" && d.recordfmt != "asciicast" {
				return fmt.Errorf("invalid screen recording format: %v", d.recordfmt)
			}

			if adminPort := ctx.Int("admin-grpc-port"); adminPort > 0 {
				adminAddr := net.JoinHostPort(ctx.String("admin-grpc-address"), fmt.Sprintf("%d", adminPort))
				adminLis, err := net.Listen("tcp", adminAddr)
				if err != nil {
					return fmt.Errorf("failed to listen for admin gRPC on %s: %w", adminAddr, err)
				}

				adminInsecure := ctx.Bool("admin-grpc-insecure")
				adminCert := ctx.String("admin-grpc-tls-cert")
				adminKey := ctx.String("admin-grpc-tls-key")
				adminCACert := ctx.String("admin-grpc-tls-cacert")

				var grpcOpts []grpc.ServerOption
				switch {
				case adminInsecure:
					if adminCert != "" || adminKey != "" || adminCACert != "" {
						return fmt.Errorf("--admin-grpc-insecure cannot be combined with --admin-grpc-tls-cert/--admin-grpc-tls-key/--admin-grpc-tls-cacert")
					}
					slog.Warn("admin gRPC API is running WITHOUT TLS (--admin-grpc-insecure); only safe on a trusted network", "address", adminAddr)
				default:
					if adminCert == "" || adminKey == "" {
						return fmt.Errorf("admin gRPC API requires --admin-grpc-tls-cert and --admin-grpc-tls-key (or pass --admin-grpc-insecure to disable TLS)")
					}
					tlsConfig, err := loadAdminTLSConfig(adminCert, adminKey, adminCACert)
					if err != nil {
						return fmt.Errorf("failed to load admin gRPC TLS config: %w", err)
					}
					grpcOpts = append(grpcOpts, grpc.Creds(credentials.NewTLS(tlsConfig)))
					if adminCACert != "" {
						slog.Info("admin gRPC API will require client certificates (mTLS)", "cacert", adminCACert)
					}
				}

				d.adminRegistry = admin.NewRegistry()
				adminSrv := admin.NewServer(d.adminRegistry, ctx.String("admin-grpc-id"), version(), d.lis.Addr().String())
				grpcSrv := grpc.NewServer(grpcOpts...)
				adminSrv.Register(grpcSrv)
				slog.Info("admin gRPC API listening", "address", adminLis.Addr().String())

				go func() {
					if err := grpcSrv.Serve(adminLis); err != nil {
						quit <- fmt.Errorf("admin gRPC server stopped: %w", err)
					}
				}()
			}

			go func() {
				quit <- d.run()
			}()

			return <-quit
		},
	}

	if err := app.Run(os.Args); err != nil {
		slog.Error("run failed", "error", err)
		os.Exit(1)
	}
}
