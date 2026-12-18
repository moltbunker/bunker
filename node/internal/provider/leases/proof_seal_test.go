//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/storage/statedb"
	"bunker.local/node/internal/testkit"
)

func TestProofSealScopeAndSigningWindow(t *testing.T) {
	ctx := t.Context()
	g, p, clock := gateFixture(t)
	m := g.transfer.manager
	issued := p.IssuedMS
	if err := g.consume(ctx, p); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Millisecond)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := g.seal(cancelled, p); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation", err)
	}
	for _, change := range []func(*peer.Probe){
		func(q *peer.Probe) { q.Receipt[0] ^= 1 },
		func(q *peer.Probe) { q.Slot.ID += "-other" },
		func(q *peer.Probe) { q.Slot.Generation++ },
		func(q *peer.Probe) { q.Challenge = [32]byte{} },
		func(q *peer.Probe) { q.Endpoint = [32]byte{} },
		func(q *peer.Probe) { q.IssuedMS-- },
		func(q *peer.Probe) { q.IssuedMS += 2 },
	} {
		wrong := p
		change(&wrong)
		if err := g.seal(ctx, wrong); !errors.Is(err, ErrDenied) {
			t.Fatal("accepted mismatched proof", err)
		}
	}
	assertLeaseClockUnchanged(t, g, issued)
	clock.Advance(9998 * time.Millisecond)
	for range 2 {
		if err := g.seal(ctx, p); err != nil {
			t.Fatal("matching seal at last valid signing millisecond", err)
		}
	}
	if _, err := m.config.Store.HeldLeases(ctx, issued); !errors.Is(err, storage.ErrLeaseClock) {
		t.Fatal("seal did not advance durable clock", err)
	}
	clock.Advance(time.Millisecond)
	// A claim remains verifiable for 15s, but signing must stop at 10s.
	if err := g.seal(ctx, p); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted delayed signing", err)
	}
	assertLeaseClockUnchanged(t, g, issued+9999)
	clock.Advance(-2 * time.Millisecond)
	if err := g.seal(ctx, p); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted clock rollback", err)
	}
}

func TestProofSealRechecksDurableHold(t *testing.T) {
	ctx := t.Context()
	g, p, clock := gateFixture(t)
	db := g.transfer.manager.config.Store
	rows, err := db.HeldLeases(ctx, p.IssuedMS)
	if err != nil || len(rows) != 1 || sha256.Sum256(rows[0].Receipt) != p.Receipt {
		t.Fatal("missing durable fixture receipt", err)
	}
	// Leave the manager's matching in-memory record intact while changing
	// the durable obligation between the probe and the final seal.
	if err := g.consume(ctx, p); err != nil {
		t.Fatal(err)
	}
	h := rows[0]
	if err := db.ReleaseLease(ctx, h.ID, h.Receipt, p.IssuedMS); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Millisecond)
	if err := g.seal(ctx, p); !errors.Is(err, storage.ErrLeaseConflict) {
		t.Fatal("cached hold overrode durable release", err)
	}
	if rows, err := db.HeldLeases(ctx, p.IssuedMS); err != nil || len(rows) != 0 {
		t.Fatal("failed seal changed clock or revived lease", err)
	}
}

// Inspect the exact committed row using a separate read-only connection.
// The two signing failures below must never undo a successful pre-sign seal.
func TestProofSealSurvivesSignerRefusal(t *testing.T) {
	for _, kind := range []string{"readiness", "retention"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			a, b := freshNode(t), freshNode(t)
			clock := testkit.NewClock(time.Now().Add(-time.Second))
			slot := slotFor(a, b, 3, clock.Now())
			cfg := configure(t, b, provider.ProviderOnly, clock.Now, slot)
			m := openManager(t, cfg)
			receipt, err := m.Reserve(ctx, a.id.Public(), propose(t, cfg, a, slot, 1))
			if err != nil {
				t.Fatal(err)
			}
			p := peer.Probe{Slot: slot, Receipt: sha256.Sum256(receipt), IssuedMS: clock.Now().UnixMilli(),
				Challenge: [32]byte{1}, Endpoint: [32]byte{2}}
			check := func(status string) {
				t.Helper()
				path := filepath.Join(b.profile.Dir(), "node.sqlite")
				uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro"}
				db, err := sql.Open("sqlite", uri.String())
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				row, err := statedb.New(db).GetProviderProof(ctx, slot.ID)
				if err != nil || row.Status != status || row.LeaseID != slot.ID || !bytes.Equal(row.ReceiptSha256, p.Receipt[:]) {
					t.Fatal("wrong durable status or receipt", err)
				}
			}
			g := proofGate{transfer: &Transfer{manager: m, slot: slot}}
			wrong := p
			wrong.Receipt[0] ^= 1
			if err := g.seal(ctx, wrong); !errors.Is(err, ErrDenied) {
				t.Fatal("accepted wrong receipt", err)
			}
			check("unissued")
			if err := g.seal(ctx, p); err != nil {
				t.Fatal(err)
			}
			check("sealed")
			switch kind {
			case "readiness":
				if raw, err := b.id.SignReadiness(p, []byte("wrong reply"), clock.Now()); raw != nil || !errors.Is(err, peer.ErrReadiness) {
					t.Fatal("wrong readiness reply signed", err)
				}
			case "retention":
				clock.Advance(10 * time.Second)
				if raw, err := b.id.SignRetention(p, clock.Now()); raw != nil || !errors.Is(err, peer.ErrRetention) {
					t.Fatal("late retention signed", err)
				}
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			if err := b.db.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			check("sealed")
		})
	}
}
