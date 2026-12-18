//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/storage"
)

func TestSubmitCheckedAfterStage(t *testing.T) {
	ctx := t.Context()
	a, b := freshNode(t), freshNode(t)
	intent, err := beginFixture(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	slot := slotFor(a, b, 2, time.Now())
	slot.Deployment = intent.ID
	cfg := configure(t, b, provider.ProviderOnly, time.Now, slot)
	manager := openManager(t, cfg)
	target, err := p2p.Start(ctx, b.id, p2p.Config{
		Enabled: true, Network: slot.Network, Listen: []string{"/ip4/127.0.0.1/tcp/0"},
		Invited: []ed25519.PublicKey{a.id.Public()}, Advertiser: cfg.Advertiser, Leases: manager,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	client, err := p2p.Start(ctx, a.id, p2p.Config{
		Enabled: true, Network: slot.Network, OutboundOnly: true, Invited: []ed25519.PublicKey{b.id.Public()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// Sign the offer directly so any connection must be from dispatch.
	proposal := propose(t, cfg, a, slot, 1)
	key := storage.LeaseIntent{Caller: "author", Deployment: intent.ID, LeaseID: slot.ID, PlanDigest: intent.Digest}
	send := func(call context.Context, raw []byte, check func(context.Context) error) ([]byte, error) {
		return SubmitChecked(call, client, a.db, key, target.Contact(), slot, raw, check)
	}
	if got, err := send(ctx, proposal, nil); !errors.Is(err, ErrDenied) || got != nil {
		t.Fatal("missing check", err)
	}
	if _, _, err := a.db.StageLease(ctx, key, nil); !errors.Is(err, storage.ErrIntentMissing) {
		t.Fatal("missing check staged proposal", err)
	}
	calls := 0
	check := func(call context.Context) error {
		calls++
		// The check runs after commit and outside the SQLite writer lock.
		raw, receipt, err := a.db.StageLease(call, key, nil)
		if err != nil || !bytes.Equal(raw, proposal) || len(receipt) != 0 {
			t.Fatal("journal unavailable before dispatch", err)
		}
		return storage.ErrLeaseClock
	}
	if got, err := send(ctx, proposal, check); !errors.Is(err, storage.ErrLeaseClock) || got != nil || calls != 1 {
		t.Fatal("failed authorization did not stop dispatch", err, calls)
	}
	if got, err := send(ctx, nil, check); !errors.Is(err, storage.ErrLeaseClock) || got != nil || calls != 2 {
		t.Fatal("retry bypassed check", err, calls)
	}
	stopped, cancel := context.WithCancel(ctx)
	defer cancel()
	if got, err := send(stopped, nil, func(context.Context) error { cancel(); return nil }); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled dispatch", err)
	}
	if client.Stats().Connections != 0 || cfg.Capacity.Stats().ActiveJobs != 0 {
		t.Fatal("provider contacted before approval")
	}
	if held, err := b.db.HeldLeases(ctx, time.Now().UnixMilli()); err != nil || len(held) != 0 {
		t.Fatal("unapproved hold", err)
	}
	receipt, err := send(ctx, nil, func(call context.Context) error { calls++; return call.Err() })
	if err != nil || calls != 3 {
		t.Fatal("approved recovery", err, calls)
	}
	if _, err := peer.VerifyLease(slot, proposal, receipt, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, err := send(ctx, nil, func(context.Context) error { return storage.ErrLeaseClock }); !errors.Is(err, storage.ErrLeaseClock) || got != nil {
		t.Fatal("disclosed cached receipt", err)
	}
	got, err := send(ctx, nil, func(call context.Context) error { return call.Err() })
	if err != nil || !bytes.Equal(got, receipt) || cfg.Capacity.Stats().ActiveJobs != slot.Limits.ParallelEvents {
		t.Fatal("cache retry changed hold", err)
	}
}
