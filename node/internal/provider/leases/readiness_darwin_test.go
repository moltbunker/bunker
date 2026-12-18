//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
)

func (n *transferNode) refreshSample(t *testing.T) {
	t.Helper()
	if err := n.cfg.Capacity.Update(scheduler.Sample{ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true, PressureKnown: true,
		FreeDiskBytes: 4 << 30, FreeMemoryBytes: 4 << 30}); err != nil {
		t.Fatal(err)
	}
}

func (n *transferNode) checkProbe(t *testing.T, a *transferNode) {
	t.Helper()
	ctx := t.Context()
	n.refreshSample(t)
	if err := n.ready.Attach(ctx, n.transfer); err != nil {
		t.Fatal(err)
	}
	p, raw, err := a.host.ProbeReadiness(ctx, n.host.Contact(), n.slot, n.receipt)
	if err != nil {
		t.Fatal("request readiness", n.slot.Slot, err)
	}
	n.probe, n.readyReply = p, raw
	reply, err := peer.VerifyReadiness(p, raw, time.Now())
	if err != nil || string(reply) != "p002\np003" {
		t.Fatal("probe reply", err)
	}
	if got, err := n.ready.Candidate(ctx, p); err != nil || !bytes.Equal(got, raw) {
		t.Fatal("candidate", err)
	}
	if got, err := n.ready.ProbeReady(ctx, a.id.Public(), p); err == nil || len(got) != 0 {
		t.Fatal("replayed challenge")
	}
	other := p
	rand.Read(other.Challenge[:])
	if _, err := n.ready.Candidate(ctx, other); err == nil {
		t.Fatal("replayed candidate")
	}
	if _, err := n.ready.ProbeReady(ctx, []byte("unrelated"), other); err == nil {
		t.Fatal("unrelated requester")
	}
	if got := n.cfg.Capacity.Stats().ActiveJobs; got != 2 {
		t.Fatal("probe leaked capacity", got)
	}
}

func (n *transferNode) failedLaunch(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	service, err := n.manager.ApproveProbe(n.slot, n.replica.Probe())
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Attach(ctx, n.transfer); err != nil {
		t.Fatal(err)
	}
	p := n.probe
	p.IssuedMS = time.Now().UnixMilli()
	rand.Read(p.Challenge[:])
	if got, err := service.ProbeReady(ctx, p.Slot.Requester[:], p); !errors.Is(err, runtime.ErrExecutable) || len(got) != 0 {
		t.Fatal("wrong executable pin", err)
	}
	if _, err := service.Candidate(ctx, p); err == nil {
		t.Fatal("failed worker produced a usable candidate")
	}
	if _, err := n.ready.Candidate(ctx, n.probe); err == nil {
		t.Fatal("failed launch left earlier candidate usable")
	}
	if n.cfg.Capacity.Stats().ActiveJobs != 0 {
		t.Fatal("failed launch leaked reservation")
	}
	rows, err := n.db.HeldLeases(ctx, time.Now().UnixMilli())
	if err != nil || len(rows) != 0 {
		t.Fatal("failed launch left a durable hold", err)
	}
	n.requireNoOffer(t)
}

// Hold the original probe within its TTL but outside the independent rate
// limit. A fresh request in the same interval must still succeed.
func (n *transferNode) checkReplayAfterCooldown(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	wait := time.Until(time.UnixMilli(n.ready.last + 1010))
	if wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	prior := n.probe
	if _, err := n.ready.Candidate(ctx, prior); err != nil {
		t.Fatal("prior probe already invalid", err)
	}
	if raw, err := n.ready.ProbeReady(ctx, n.id.Public(), prior); err == nil || len(raw) != 0 {
		t.Fatal("accepted replay after cooldown")
	}
	p, raw, err := n.host.ProbeReadiness(ctx, n.host.Contact(), n.slot, n.receipt)
	if err != nil || p.Challenge == prior.Challenge || len(raw) == 0 {
		t.Fatal("fresh probe after cooldown", err)
	}
	if _, err := n.ready.Candidate(ctx, prior); err == nil {
		t.Fatal("returned superseded candidate")
	}
	n.probe, n.readyReply = p, raw
}
