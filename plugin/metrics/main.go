//go:build full || e2e

package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/tg123/sshpiper/libplugin"
	"github.com/urfave/cli/v2"
)

func main() {
	libplugin.CreateAndRunPluginTemplate(&libplugin.PluginTemplate{
		Name:  "metrics",
		Usage: "sshpiperd metrics plugin, expose prometheus metrics after login",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:     "address",
				Usage:    "Metrics server listen address",
				Required: false,
				EnvVars:  []string{"SSHPIPERD_METRICS_ADDRESS"},
			},
			&cli.IntFlag{
				Name:     "port",
				Usage:    "Metrics server listen port",
				Required: false,
				Value:    9000,
				EnvVars:  []string{"SSHPIPERD_METRICS_PORT"},
			},
			&cli.BoolFlag{
				Name:     "collect-pipe-create-errors",
				Usage:    "Collect metrics on pipe creation errors",
				Required: false,
				Value:    false,
				EnvVars:  []string{"SSHPIPERD_METRICS_COLLECT_PIPE_CREATE_ERRORS"},
			},
			&cli.BoolFlag{
				Name:     "collect-upstream-auth-failures",
				Usage:    "Collect metrics on upstream auth failures",
				Required: false,
				Value:    false,
				EnvVars:  []string{"SSHPIPERD_METRICS_COLLECT_UPSTREAM_AUTH_FAILURES"},
			},
		},
		CreateConfig: func(c *cli.Context) (*libplugin.SshPiperPluginConfig, error) {
			port := c.Int("port")
			address := c.String("address")
			bindAddress := fmt.Sprintf("%v:%v", address, port)
			metrics, config := newPrometheusMetrics(
				c.Bool("collect-pipe-create-errors"), c.Bool("collect-upstream-auth-failures"),
			)
			go func(metrics *prometheusMetrics, bindAddress string) {
				if err := metrics.ListenAndServe(bindAddress); err != nil {
					slog.Error("metrics server error", "error", err)
				}
			}(metrics, bindAddress)
			slog.Info("metrics server is listening", "bind_address", bindAddress)
			return config, nil
		},
	})
}

func newPrometheusMetrics(collectPipeCreateErrors, collectUpstreamAuthFailures bool) (*prometheusMetrics, *libplugin.SshPiperPluginConfig) {
	registry := prometheus.NewRegistry()
	openConnections := prometheus.NewGaugeVec(
		// sshpiper_pipe_open_connections
		prometheus.GaugeOpts{
			Namespace: "sshpiper",
			Subsystem: "pipe",
			Name:      "open_connections",
			Help:      "Number of open connections that currently exist partitioned by remote_addr and user",
		},
		[]string{"remote_addr", "username"},
	)
	registry.MustRegister(openConnections)

	metrics := &prometheusMetrics{
		registry:        registry,
		openConnections: openConnections,
		open:            make(map[pipeLabels]map[string]struct{}),
		coalesced: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: "sshpiper", Name: "coalesced_outcomes_total",
			Help: "Outcome events summarized during subscriber queue overflow, by callback",
		}, []string{"callback"}),
	}
	registry.MustRegister(metrics.coalesced)
	config := &libplugin.SshPiperPluginConfig{
		Peer:              &libplugin.PeerConfig{SupportsV1: true, Recover: metrics.recover},
		PipeStartCallback: metrics.pipeStartCallback,
		PipeErrorCallback: metrics.pipeErrorCallback,
	}

	// Optional metrics
	if collectPipeCreateErrors {
		metrics.pipeCreateErrors = prometheus.NewCounterVec(
			// sshpiper_pipe_create_errors
			prometheus.CounterOpts{
				Namespace: "sshpiper",
				Subsystem: "pipe",
				Name:      "create_errors",
				Help:      "Number of create pipe errors partitioned by remote_addr",
			},
			[]string{"remote_addr"},
		)
		registry.MustRegister(metrics.pipeCreateErrors)
		config.PipeCreateErrorCallback = metrics.pipeCreateErrorCallback
	}
	if collectUpstreamAuthFailures {
		metrics.upstreamAuthFailures = prometheus.NewCounterVec(
			// sshpiper_upstream_auth_failures
			prometheus.CounterOpts{
				Namespace: "sshpiper",
				Subsystem: "upstream",
				Name:      "auth_failures",
				Help:      "Number of upstream auth failures partitioned by remote_addr, user, and method",
			},
			[]string{"remote_addr", "user", "method"},
		)
		registry.MustRegister(metrics.upstreamAuthFailures)
		config.UpstreamAuthFailureCallback = metrics.upstreamAuthFailureCallback
	}
	return metrics, config
}

type prometheusMetrics struct {
	registry *prometheus.Registry

	mu                   sync.Mutex
	open                 map[pipeLabels]map[string]struct{}
	openConnections      *prometheus.GaugeVec
	coalesced            *prometheus.CounterVec
	pipeCreateErrors     *prometheus.CounterVec
	upstreamAuthFailures *prometheus.CounterVec
}

type pipeLabels struct{ addr, user string }

func (ms *prometheusMetrics) recover(item *libplugin.OutcomeRecovery) {
	if conn := item.GetOpenPipe(); conn != nil {
		ms.pipeStartCallback(conn)
		return
	}
	if gap := item.GetGap(); gap != nil {
		if gap.Started != 0 || gap.Closed != 0 {
			ms.mu.Lock()
			clear(ms.open)
			ms.openConnections.Reset()
			ms.mu.Unlock()
		}
		for callback, count := range map[string]uint64{
			"auth.failed": gap.AuthFailed, "pipe.create_failed": gap.CreateFailed,
			"pipe.started": gap.Started, "pipe.closed": gap.Closed,
		} {
			if count != 0 {
				ms.coalesced.WithLabelValues(callback).Add(float64(count))
			}
		}
	}
}

func (ms *prometheusMetrics) ListenAndServe(addr string) error {
	http.Handle("/metrics", promhttp.InstrumentMetricHandler(
		ms.registry, promhttp.HandlerFor(ms.registry, promhttp.HandlerOpts{
			ErrorLog: errorLogger{},
		}),
	))
	return http.ListenAndServe(addr, nil)
}

func (ms *prometheusMetrics) pipeStartCallback(conn libplugin.ConnMetadata) {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	key := pipeLabels{conn.RemoteAddr(), conn.User()}
	ids := ms.open[key]
	if ids == nil {
		ids = make(map[string]struct{})
		ms.open[key] = ids
	}
	ids[conn.UniqueID()] = struct{}{}
	ms.openConnections.WithLabelValues(key.addr, key.user).Set(float64(len(ids)))
}

func (ms *prometheusMetrics) pipeErrorCallback(conn libplugin.ConnMetadata, _ error) {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	key := pipeLabels{conn.RemoteAddr(), conn.User()}
	ids := ms.open[key]
	delete(ids, conn.UniqueID())
	if len(ids) == 0 {
		delete(ms.open, key)
		ms.openConnections.DeleteLabelValues(key.addr, key.user)
	} else {
		ms.openConnections.WithLabelValues(key.addr, key.user).Set(float64(len(ids)))
	}
}

func (ms *prometheusMetrics) pipeCreateErrorCallback(remoteAddr string, _ error) {
	counter, err := ms.pipeCreateErrors.GetMetricWithLabelValues(remoteAddr)
	if err != nil {
		slog.Error("failed to get counter for pipe create error callback", "error", err)
		return
	}
	counter.Inc()
}

func (ms *prometheusMetrics) upstreamAuthFailureCallback(conn libplugin.ConnMetadata, method string, _ error, _ []string) {
	counter, err := ms.upstreamAuthFailures.GetMetricWithLabelValues(conn.RemoteAddr(), conn.User(), method)
	if err != nil {
		slog.Error("failed to get counter for upstream auth failure callback", "error", err)
		return
	}
	counter.Inc()
}

type errorLogger struct{}

func (l errorLogger) Println(v ...any) {
	slog.Error("prometheus handler error", "details", fmt.Sprintln(v...))
}
