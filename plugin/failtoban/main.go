//go:build full || e2e

package main

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"go4.org/netipx"

	gocache "github.com/patrickmn/go-cache"
	"github.com/tg123/sshpiper/libplugin"
	"github.com/urfave/cli/v2"
)

func main() {
	libplugin.CreateAndRunPluginTemplate(&libplugin.PluginTemplate{
		Name:  "failtoban",
		Usage: "failtoban plugin, block ip after too many auth failures",
		Flags: []cli.Flag{
			&cli.IntFlag{
				Name:    "max-failures",
				Usage:   "max failures",
				EnvVars: []string{"SSHPIPERD_FAILTOBAN_MAX_FAILURES"},
				Value:   5,
			},
			&cli.DurationFlag{
				Name:    "ban-duration",
				Usage:   "ban duration",
				EnvVars: []string{"SSHPIPERD_FAILTOBAN_BAN_DURATION"},
				Value:   60 * time.Minute,
			},
			&cli.BoolFlag{
				Name:    "log-only",
				Usage:   "log only mode, no ban, useful for working with other tools like fail2ban",
				EnvVars: []string{"SSHPIPERD_FAILTOBAN_LOG_ONLY"},
				Value:   false,
			},
			&cli.StringSliceFlag{
				Name:    "ignore-ip",
				Usage:   "ignore ip, will not ban host matches from these ip addresses",
				EnvVars: []string{"SSHPIPERD_FAILTOBAN_IGNORE_IP"},
				Value:   cli.NewStringSlice(),
			},
		},
		CreateConfig: func(c *cli.Context) (*libplugin.SshPiperPluginConfig, error) {
			maxFailures := c.Int("max-failures")
			banDuration := c.Duration("ban-duration")
			logOnly := c.Bool("log-only")
			ignoreIP := c.StringSlice("ignore-ip")
			cache := gocache.New(banDuration, banDuration/2*3)
			whitelist := buildIPSet(ignoreIP)

			// register signal handler
			go func() {
				sigChan := make(chan os.Signal, 1)
				signal.Notify(sigChan, syscall.SIGHUP)

				for {
					<-sigChan
					cache.Flush()
					slog.Info("failtoban cache reset due to SIGHUP")
				}
			}()

			return &libplugin.SshPiperPluginConfig{
				Peer: &libplugin.PeerConfig{SupportsV1: true},
				NoClientAuthCallback: func(conn libplugin.ConnMetadata) (*libplugin.Upstream, error) {
					// Legacy chain handoff; not registered with v2 listeners.
					return &libplugin.Upstream{
						Auth: libplugin.CreateNextPluginAuth(map[string]string{}),
					}, nil
				},
				NewConnectionCallback: func(conn libplugin.ConnMetadata) error {
					if logOnly {
						return nil
					}

					ip, _, _ := net.SplitHostPort(conn.RemoteAddr())
					ip0, _ := netip.ParseAddr(ip)

					if whitelist.Contains(ip0) {
						slog.Debug("failtoban whitelist ignored", "ip", ip0)
						return nil
					}

					failed, found := cache.Get(ip)
					if !found {
						// init
						return cache.Add(ip, 0, banDuration)
					}

					if failed.(int) >= maxFailures {
						err := fmt.Errorf("failtoban: ip %v too auth many failures", ip)
						slog.Warn(err.Error())
						return err
					}

					return nil
				},
				UpstreamAuthFailureCallback: func(conn libplugin.ConnMetadata, method string, err error, allowmethods []string) {
					ip, _, _ := net.SplitHostPort(conn.RemoteAddr())
					ip0, _ := netip.ParseAddr(ip)

					if whitelist.Contains(ip0) {
						slog.Debug("failtoban whitelist ignored", "ip", ip0)
						return
					}

					failed, _ := cache.IncrementInt(ip, 1)
					slog.Warn("failtoban auth failed", "ip", ip, "fail_count", failed, "max_failures", maxFailures)
				},
				PipeCreateErrorCallback: func(remoteAddr string, err error) {
					ip, _, _ := net.SplitHostPort(remoteAddr)
					ip0, _ := netip.ParseAddr(ip)

					if whitelist.Contains(ip0) {
						slog.Debug("failtoban whitelist ignored", "ip", ip0)
						return
					}

					failed, _ := cache.IncrementInt(ip, 1)
					slog.Warn("failtoban pipe create failed", "ip", ip, "reason", err, "fail_count", failed, "max_failures", maxFailures)
				},
			}, nil
		},
	})
}

func buildIPSet(cidrs []string) *netipx.IPSet {
	var ipsetBuilder netipx.IPSetBuilder

	for _, cidr := range cidrs {
		if strings.Contains(cidr, "/") {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil {
				slog.Debug("failtoban error parsing ignore IP", "error", err)
				continue
			}
			ipsetBuilder.AddPrefix(prefix)
		} else {
			ip, err := netip.ParseAddr(cidr)
			if err != nil {
				slog.Debug("failtoban error parsing ignore IP", "error", err)
				continue
			}
			ipsetBuilder.Add(ip)
		}
	}
	ipset, err := ipsetBuilder.IPSet()
	if err != nil {
		slog.Debug("failtoban error getting IPSet", "error", err)
	}
	return ipset
}
