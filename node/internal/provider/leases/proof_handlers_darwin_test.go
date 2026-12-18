//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/storage/statedb"
)

// Each handler must seal the first proof on its own. Sharing a lease between
// probes would let one handler mask a missing seal in the other.
func TestProofHandlersSeal(t *testing.T) {
	f := signedFixture(t)
	validator, validatorPin := localImage(t, "bunker-validator")
	worker, workerPin := localImage(t, "bunker-worker")
	for _, kind := range []string{"readiness", "retention"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			v := f.verify(t)
			a, b := &transferNode{node: freshNode(t)}, &transferNode{node: freshNode(t)}
			intent, err := a.db.BeginIntent(ctx, "author", "deploy", v.PlanDigest(), f.approvalID)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			for i, n := range []*transferNode{a, b} {
				mode := provider.ProviderOnly
				if n == a {
					mode = provider.Hybrid
				}
				n.slot = slotFor(a.node, n.node, uint32(i+1), now)
				n.slot.Deployment, n.slot.Agent, n.slot.Release = intent.ID, f.pin.Agent, f.pin.Digest
				n.slot.Generation = f.pin.Generation
				n.slot.WorkerMemoryBytes = 512 << 20
				replica := n.setupWithWorker(t, mode, v, validator, validatorPin, worker, workerPin)
				if err := n.db.AuthorizeRelease(ctx, v); err != nil {
					t.Fatal(err)
				}
				n.ready, err = n.manager.ApproveProbe(n.slot, replica.Probe())
				if err != nil {
					t.Fatal(err)
				}
			}
			if kind == "retention" {
				b.retention, err = b.transfer.ApproveRetention()
				if err != nil {
					t.Fatal(err)
				}
			}
			source, err := a.transfer.Source("author", []Slot{b.slot})
			if err != nil {
				t.Fatal(err)
			}
			a.listen(t, source, b.id.Public())
			b.listen(t, nil, a.id.Public())
			a.reserve(t, a, intent)
			if err := source.Stage(ctx, f.component); err != nil {
				t.Fatal("stage", err)
			}
			b.reserve(t, a, intent)
			if err := b.transfer.Retain(ctx, b.host); err != nil {
				t.Fatal("retain", err)
			}
			probe := a.host.ProbeRetention
			if kind == "readiness" {
				probe = a.host.ProbeReadiness
				if err := b.ready.Attach(ctx, b.transfer); err != nil {
					t.Fatal(err)
				}
			}

			receipt := sha256.Sum256(b.receipt)
			check := func(status string) {
				t.Helper()
				uri := url.URL{Scheme: "file", Path: filepath.Join(b.profile.Dir(), "node.sqlite"), RawQuery: "mode=ro"}
				db, err := sql.Open("sqlite", uri.String())
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				row, err := statedb.New(db).GetProviderProof(ctx, b.slot.ID)
				if err != nil || row.LeaseID != b.slot.ID || !bytes.Equal(row.ReceiptSha256, receipt[:]) || row.Status != status {
					t.Fatalf("expected %s proof for this receipt, got %q (%v)", status, row.Status, err)
				}
			}
			check("unissued")
			b.refreshSample(t)
			p, raw, err := probe(ctx, b.host.Contact(), b.slot, b.receipt)
			if err != nil || p.Slot != b.slot || p.Receipt != receipt {
				t.Fatal("probe for held lease", err)
			}
			if kind == "readiness" {
				reply, err := peer.VerifyReadiness(p, raw, time.Now())
				if err != nil || string(reply) != "p002\np003" {
					t.Fatal("signed worker reply", err)
				}
			} else if err := peer.VerifyRetention(p, raw, time.Now()); err != nil {
				t.Fatal("signed retention", err)
			}
			check("sealed")
		})
	}
}
