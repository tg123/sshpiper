// Package main implements sshpiperd-webadmin, an aggregating admin server
// that connects to one or more sshpiperd admin gRPC endpoints and exposes a
// browser-friendly HTTP API and embedded web UI.
//
// It is intentionally a separate binary from sshpiperd so that it can:
//
//   - run on a dedicated host with restricted network access;
//   - manage many sshpiperd instances through a single dashboard; and
//   - share its aggregator/discovery code with a future sshpiperd-admin CLI.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/tg123/sshpiper/cmd/internal/slogutil"
	"github.com/tg123/sshpiper/cmd/sshpiperd-webadmin/internal/aggregator"
	"github.com/tg123/sshpiper/cmd/sshpiperd-webadmin/internal/httpapi"
	"github.com/tg123/sshpiper/libadmin"
	"github.com/urfave/cli/v2"
)

var mainver = "(devel)"

func version() string {
	v := mainver
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 9 {
				v = fmt.Sprintf("%s, %s", v, s.Value[:9])
			}
		}
		v = fmt.Sprintf("%s, %s", v, bi.GoVersion)
	}
	return v
}

func main() {
	app := &cli.App{
		Name:        "sshpiperd-webadmin",
		Usage:       "browser-based admin dashboard for one or more sshpiperd instances",
		Description: "sshpiperd-webadmin connects to sshpiperd admin gRPC endpoints and exposes a unified HTTP UI for listing live SSH sessions, viewing live screen output, and killing sessions.\nhttps://github.com/tg123/sshpiper",
		Version:     version(),
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "address",
				Aliases: []string{"l"},
				Value:   "127.0.0.1",
				Usage:   "listening address for the HTTP UI",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_ADDRESS"},
			},
			&cli.IntFlag{
				Name:    "port",
				Aliases: []string{"p"},
				Value:   8080,
				Usage:   "listening port for the HTTP UI",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_PORT"},
			},
			&cli.StringSliceFlag{
				Name:    "sshpiperd",
				Usage:   "address of a sshpiperd admin gRPC endpoint (host:port). Repeat for multiple instances",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_ENDPOINTS"},
			},
			&cli.BoolFlag{
				Name:    "insecure",
				Value:   true,
				Usage:   "use plaintext gRPC when connecting to sshpiperd admin endpoints",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_INSECURE"},
			},
			&cli.StringFlag{
				Name:    "tls-cacert",
				Usage:   "CA cert used to verify sshpiperd admin TLS endpoints; ignored when --insecure",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_TLS_CACERT"},
			},
			&cli.StringFlag{
				Name:    "tls-cert",
				Usage:   "client cert used when connecting to sshpiperd admin TLS endpoints; ignored when --insecure",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_TLS_CERT"},
			},
			&cli.StringFlag{
				Name:    "tls-key",
				Usage:   "client key used when connecting to sshpiperd admin TLS endpoints; ignored when --insecure",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_TLS_KEY"},
			},
			&cli.DurationFlag{
				Name:    "refresh-interval",
				Value:   30 * time.Second,
				Usage:   "how often to refresh the discovered sshpiperd endpoint list and ServerInfo cache",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_REFRESH_INTERVAL"},
			},
			&cli.BoolFlag{
				Name:    "allow-kill",
				Value:   true,
				Usage:   "allow the UI to kill sessions; set to false for read-only deployments",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_ALLOW_KILL"},
			},
			&cli.StringFlag{
				Name:    "oidc-issuer-url",
				Usage:   "HTTPS issuer of the OIDC ID tokens required on all HTTP requests; also set --oidc-client-id",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_OIDC_ISSUER_URL"},
			},
			&cli.StringFlag{
				Name:    "oidc-client-id",
				Usage:   "expected ID token audience (the OAuth2 Proxy client ID)",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_OIDC_CLIENT_ID"},
			},
			&cli.BoolFlag{
				Name:    "disable-jwt-check",
				Usage:   "serve the dashboard and API without authentication; for trusted local deployments only",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_DISABLE_JWT_CHECK"},
			},
			&cli.StringFlag{
				Name:    "kill-group",
				Usage:   "OIDC group allowed to kill sessions when --allow-kill is enabled; OIDC users are read-only if unset",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_KILL_GROUP"},
			},
			&cli.StringFlag{
				Name:    "web-static-path",
				Value:   "",
				Usage:   "where to serve the browser UI from: empty = embedded build (default), 'disable' = no UI (API only), or a directory path on disk",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_WEB_STATIC_PATH"},
			},
			&cli.StringFlag{
				Name:    "log-level",
				Value:   "info",
				Usage:   "log level: debug, info, warn, error",
				EnvVars: []string{"SSHPIPERD_WEBADMIN_LOG_LEVEL"},
			},
		},
		Action: func(ctx *cli.Context) error {
			level, err := slogutil.ParseLevel(ctx.String("log-level"))
			if err != nil {
				slog.Warn("unknown log level, falling back to info", "logLevel", ctx.String("log-level"), "error", err)
			}
			slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

			endpoints := ctx.StringSlice("sshpiperd")
			// Also accept comma-separated values from the env var to make
			// container deployments easier (single env var with a list).
			// Explicit --sshpiperd flags always take precedence; the env
			// var is only consulted when no flags were provided.
			if len(endpoints) == 0 {
				if envEndpoints := os.Getenv("SSHPIPERD_WEBADMIN_ENDPOINTS"); envEndpoints != "" {
					for _, e := range strings.Split(envEndpoints, ",") {
						if e = strings.TrimSpace(e); e != "" {
							endpoints = append(endpoints, e)
						}
					}
				}
			}
			if len(endpoints) == 0 {
				return fmt.Errorf("no sshpiperd endpoints configured: pass --sshpiperd <addr> at least once or set SSHPIPERD_WEBADMIN_ENDPOINTS")
			}

			oidcCtx := oidc.ClientContext(ctx.Context, &http.Client{Timeout: 10 * time.Second})
			auth, err := httpapi.NewOIDCAuth(oidcCtx, ctx.String("oidc-issuer-url"), ctx.String("oidc-client-id"), ctx.String("kill-group"), ctx.Bool("disable-jwt-check"))
			if err != nil {
				return err
			}
			if auth == nil {
				slog.Warn("JWT check disabled; web admin accepts unauthenticated requests", "allowKill", ctx.Bool("allow-kill"))
			}
			discovery := libadmin.NewStaticDiscovery(endpoints)
			dialOpts := libadmin.DialOptions{
				Insecure: ctx.Bool("insecure"),
				CAFile:   ctx.String("tls-cacert"),
				CertFile: ctx.String("tls-cert"),
				KeyFile:  ctx.String("tls-key"),
			}
			agg := aggregator.New(discovery, dialOpts, ctx.Duration("refresh-interval"))
			defer agg.Close()

			// Initial refresh so the first request is served from a populated cache.
			if _, errs := agg.Refresh(context.Background()); len(errs) > 0 {
				for _, e := range errs {
					slog.Warn("initial refresh failed", "error", e)
				}
			}
			agg.StartBackgroundRefresh()

			handler := httpapi.New(agg, httpapi.Options{
				AllowKill:  ctx.Bool("allow-kill"),
				OIDC:       auth,
				Version:    version(),
				StaticPath: ctx.String("web-static-path"),
			})

			addr := fmt.Sprintf("%s:%d", ctx.String("address"), ctx.Int("port"))
			slog.Info("sshpiperd-webadmin listening", "version", version(), "address", addr, "endpoints", len(endpoints))
			srv := &http.Server{
				Addr:              addr,
				Handler:           handler,
				ReadHeaderTimeout: 10 * time.Second,
			}
			return srv.ListenAndServe()
		},
	}

	if err := app.Run(os.Args); err != nil {
		slog.Error("run failed", "error", err)
		os.Exit(1)
	}
}
