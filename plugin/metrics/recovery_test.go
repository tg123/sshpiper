//go:build full || e2e

package main

import (
	"testing"

	"github.com/tg123/sshpiper/libplugin"
)

func TestRecoveryRebuildsLiveGauges(t *testing.T) {
	ms, cfg := newPrometheusMetrics(false, false)
	stale := &libplugin.ConnMeta{UniqId: "closed", FromAddr: "old"}
	open := &libplugin.ConnMeta{UniqId: "live", FromAddr: "new"}
	cfg.PipeStartCallback(stale)
	cfg.Peer.Recover(&libplugin.OutcomeRecovery{Item: &libplugin.OutcomeRecovery_Gap{Gap: &libplugin.OutcomeGap{Closed: 2}}})
	cfg.Peer.Recover(&libplugin.OutcomeRecovery{Item: &libplugin.OutcomeRecovery_OpenPipe{OpenPipe: open}})
	cfg.PipeStartCallback(open) // raced the inventory walk
	check := func(open bool) {
		t.Helper()
		families, err := ms.registry.Gather()
		if err != nil {
			t.Fatal(err)
		}
		var sawOpen, sawGap bool
		for _, f := range families {
			switch f.GetName() {
			case "sshpiper_pipe_open_connections":
				sawOpen = true
				if len(f.Metric) != 1 || f.Metric[0].GetGauge().GetValue() != 1 || f.Metric[0].Label[0].GetValue() != "new" {
					t.Fatalf("stale or duplicated connection: %s", f)
				}
			case "sshpiper_coalesced_outcomes_total":
				sawGap = len(f.Metric) == 1 && f.Metric[0].GetCounter().GetValue() == 2
			}
		}
		if open != sawOpen || !sawGap {
			t.Fatalf("wrong open/gap metrics: %v", families)
		}
	}
	check(true)
	cfg.PipeErrorCallback(open, nil)
	check(false)
}
