package main

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/provider/leases"
	"bunker.local/node/internal/runtime"
)

func TestStageOptionsExplicitStandby(t *testing.T) {
	ctx := t.Context()
	at := time.Now().Unix()
	cfg, ordinary := signedStageArgs(t, at, 2, nil)
	normal, err := parseStage(ctx, cfg, ordinary)
	if err != nil || normal.standby {
		t.Fatal("ordinary stage changed", err)
	}
	args := stageValue(ordinary, "slot", "standby")
	in, err := parseStage(ctx, cfg, args)
	if err != nil || !in.standby {
		t.Fatal("standby rejected", err)
	}
	want := normal.slot
	want.Slot = 1
	if in.slot != want || in.slot.Provider == in.slot.Requester {
		t.Fatal("standby scope changed")
	}
	reject := func(args []string) {
		t.Helper()
		if got, err := parseStage(ctx, cfg, args); err == nil || got != nil {
			t.Fatal("ambiguous standby accepted")
		}
	}
	for _, value := range []string{"1", "01", "4", "Standby", "STANDBY", "standby ", "spare"} {
		reject(stageValue(args, "slot", value))
	}
	reject(append(slices.Clone(args), "--stage-slot", "2"))
	reject(append(slices.Clone(ordinary), "--stage-slot", "standby"))
	reject(stageValue(args, "provider", readerKey(1)))
	reject(stageValue(args, "start-ms", strconv.FormatInt(in.release.Issued()*1000, 10)))
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := parseStage(stopped, cfg, args); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled standby enabled", err)
	}
}

func TestStageStandbyBindsReservationOnly(t *testing.T) {
	ctx := t.Context()
	cfg, args := signedStageArgs(t, time.Now().Unix(), 1, nil)
	in, err := parseStage(ctx, cfg, stageValue(args, "slot", "standby"))
	if err != nil {
		t.Fatal(err)
	}
	// Test capability binding only. No listener or installed worker starts.
	session := &providerSession{staging: true, ad: &provider.Advertiser{}, transfer: &leases.Transfer{}, replica: &runtime.PaperReplica{}}
	s, err := in.bindStaging(ctx, ctx, session, &cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer session.stop()
	if cfg.Advertiser != session.ad || cfg.Leases != s || cfg.Readiness != nil || cfg.Retention != nil ||
		cfg.Artifacts != nil || cfg.Paper != nil || cfg.Directory != nil || s.transfer != nil || s.replica != nil ||
		s.cutover.UnixMilli() != in.slot.StartsMS || s.MatchesReadiness(cfg.Network, nil) || s.MatchesRetention(cfg.Network, nil) {
		t.Fatal("standby exposed additional services")
	}
	if got, err := s.ProbeReady(ctx, nil, peer.Probe{}); !errors.Is(err, leases.ErrDenied) || got != nil {
		t.Fatal("readiness exposed", err)
	}
	if got, err := s.ProbeRetention(ctx, nil, peer.Probe{}); !errors.Is(err, leases.ErrDenied) || got != nil {
		t.Fatal("retention exposed", err)
	}
}
