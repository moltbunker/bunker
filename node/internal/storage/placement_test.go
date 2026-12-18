//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/storage/statedb"
)

type placementCase struct {
	caller, deployment string
	v                  release.Verified
	approval           []byte
	members            [3]routing.SelectionMember
}

func (p placementCase) lock(ctx context.Context, s *Store) ([32]byte, error) {
	return s.LockPlacement(ctx, p.caller, p.deployment, p.v, p.approval, p.members)
}

func (p placementCase) deny(t *testing.T, s *Store) {
	t.Helper()
	if got, err := p.lock(t.Context(), s); err == nil || got != [32]byte{} {
		t.Fatal("returned a placement commitment on rejected input", err)
	}
}

func (p placementCase) accept(t *testing.T, s *Store) [32]byte {
	t.Helper()
	want, err := routing.SelectPlacement(p.v, p.deployment, p.members)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.lock(t.Context(), s)
	if err != nil || got != want || got == [32]byte{} {
		t.Fatal("failed to lock the exact placement", err)
	}
	return got
}

func placementOwner() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{27}, ed25519.SeedSize))
}

// Sign only public commitments with a synthetic owner. This test makes no
// claims about the presence of the component, a builder or a running worker.
func placementRelease(t *testing.T, generation uint64, previous [32]byte, issued int64) release.Verified {
	t.Helper()
	v, _, _ := signedPlacementRelease(t, generation, previous, issued)
	return v
}

func signedPlacementRelease(t *testing.T, generation uint64, previous [32]byte, issued int64) (release.Verified, manifest.Plan, []byte) {
	t.Helper()
	yaml, err := os.ReadFile("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := manifest.ParseYAML(yaml)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := plan.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	commitment := func(s string) [32]byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != sha256.Size {
			t.Fatal("invalid fixture digest")
		}
		return [32]byte(b)
	}
	owner := placementOwner()
	defer clear(owner)
	pin := release.Pin{Network: plan.Network.Alias, Owner: [32]byte(owner.Public().(ed25519.PublicKey)),
		Agent: sha256.Sum256([]byte("disposable placement")), Generation: generation}
	body, err := records.Canonical(map[int]any{
		1: "bunker/public-release", 2: 1, 3: pin.Network, 4: pin.Owner, 5: pin.Agent, 6: generation,
		7: previous, 8: sha256.Sum256(normalized), 9: sha256.Sum256([]byte("test-only evidence")),
		10: commitment(paper.ComponentSHA256), 11: paper.ComponentBytes,
		12: [][32]byte{
			commitment("8be9f5f16a0c1232495667e9983430b19cc3ea56b0b9172aa22f8f2ba8aac658"),
			commitment("9b698ee10303e93f249a2de63aff4e33a7e95c1ed8eedb4823c7989f80648a26"),
		},
		13: commitment("65c9fd960ee021839410dd1ee57d3eb95ac871484fcb3bac636e61e27f77fd67"),
		14: commitment("f9923512e57fc561b6c830cf74fdf3177b01416732f2532d6785f08e2108cc1e"),
		15: plan.Name, 16: plan.Network.Protocol, 17: plan.Network.PublicRoutes,
		18: plan.Service.Limits, 19: issued, 20: issued + 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pin.Digest = sha256.Sum256(body)
	signed, err := records.Seal(owner, body)
	if err != nil {
		t.Fatal(err)
	}
	v, err := release.Verify(t.Context(), plan, pin, signed, time.Unix(issued, 0))
	if err != nil {
		t.Fatal(err)
	}
	return v, plan, signed
}

func placementApprovalID(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func placementFixture(t *testing.T) (*Store, placementCase, [3]*peer.Identity) {
	t.Helper()
	s, p, ids := coldPlacementFixture(t)
	if err := s.AuthorizeRelease(t.Context(), p.v); err != nil {
		t.Fatal(err)
	}
	return s, p, ids
}

func coldPlacementFixture(t *testing.T) (*Store, placementCase, [3]*peer.Identity) {
	t.Helper()
	ctx := t.Context()
	var ids [3]*peer.Identity
	var s *Store
	for i := range ids {
		dir, err := profile.Open(privateDir(t))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = dir.Close() })
		id, err := peer.LoadOrCreate(dir.Dir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = id.Close() })
		ids[i] = id
		if i == 0 {
			s = mustOpen(t, dir.Dir())
			if err := s.BindPeer(ctx, id.Public()); err != nil {
				t.Fatal(err)
			}
		}
	}
	pins := ControlPins{
		CLI: sha256.Sum256(bytes.Repeat([]byte{21}, 32)), Desktop: sha256.Sum256(bytes.Repeat([]byte{22}, 32)),
	}
	if err := s.BindControl(ctx, pins); err != nil {
		t.Fatal(err)
	}
	v := placementRelease(t, 1, [32]byte{}, time.Now().Unix()-10)
	pin := v.Pin()
	owner := placementOwner()
	defer clear(owner)
	approval, err := records.SignPlan(owner, pin.Network, v.PlanDigest(), time.Unix(v.Expires()+60, 0))
	if err != nil {
		t.Fatal(err)
	}
	p := placementCase{caller: "cli-" + hex.EncodeToString(pins.CLI[:]), v: v, approval: approval}
	intent, err := s.BeginIntent(ctx, p.caller, "request", v.PlanDigest(), placementApprovalID(approval))
	if err != nil {
		t.Fatal(err)
	}
	p.deployment = intent.ID
	for i, id := range ids {
		slot := peer.LeaseSlot{
			Network: pin.Network, Provider: [32]byte(id.Public()), Requester: [32]byte(ids[0].Public()),
			Agent: pin.Agent, Release: pin.Digest, Deployment: intent.ID, Slot: uint32(i + 1), Generation: pin.Generation,
			Job: fmt.Sprintf("job-%d", i+1), ID: fmt.Sprintf("lease-%d", i+1),
			StartsMS: v.Issued() * 1000, EndsMS: v.Expires() * 1000, Limits: v.Limits(),
			WorkerMemoryBytes: 512 << 20, StorageBytes: uint64(v.Size()), TrafficBytesPerSecond: paper.MaxExchangeBytes,
			Privacy: "public", Cancellation: peer.ReleaseRule,
		}
		listeners := []string{fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", 3001+i)}
		body, err := records.Canonical([]any{pin.Network, []byte(id.Public()), listeners})
		if err != nil {
			t.Fatal(err)
		}
		p.members[i] = routing.SelectionMember{Slot: slot, Endpoint: sha256.Sum256(body)}
	}
	return s, p, ids
}

func TestLockPlacementOriginalApprovalAndPrincipal(t *testing.T) {
	s, p, _ := placementFixture(t)
	ctx := t.Context()
	owner := placementOwner()
	defer clear(owner)
	v, pin := p.v, p.v.Pin()
	other, err := records.SignPlan(owner, pin.Network, v.PlanDigest(), time.Unix(v.Expires()+61, 0))
	if err != nil || bytes.Equal(p.approval, other) || records.VerifyPlan(other, pin.Owner[:], pin.Network, v.PlanDigest(), time.Now()) != nil {
		t.Fatal("expected a second valid approval", err)
	}
	// BeginIntent is idempotent by caller, request and plan. It must not
	// replace the original envelope hash with the one from this retry.
	if got, err := s.BeginIntent(ctx, p.caller, "request", v.PlanDigest(), placementApprovalID(other)); err != nil || got.ID != p.deployment {
		t.Fatal("unexpected deployment on retry", err)
	}
	for _, raw := range [][]byte{nil, other, append(bytes.Clone(p.approval), 0)} {
		wrong := p
		wrong.approval = raw
		wrong.deny(t, s)
	}
	for _, caller := range []string{"cli-" + placementApprovalID([]byte("another client")), "desktop-" + p.caller[4:]} {
		wrong := p
		wrong.caller = caller
		wrong.deny(t, s)
	}
	// A structurally valid but different local requester is not bound to
	// this profile. Preserve all placement checks apart from the local pin.
	wrong := p
	otherPeer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{44}, 32)).Public().(ed25519.PublicKey)
	wrong.members[0].Slot.Provider = [32]byte(otherPeer)
	for i := range wrong.members {
		wrong.members[i].Slot.Requester = [32]byte(otherPeer)
	}
	if _, err := routing.SelectPlacement(v, p.deployment, wrong.members); err != nil {
		t.Fatal("expected structurally valid alternative peer", err)
	}
	wrong.deny(t, s)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := p.lock(cancelled, s); !errors.Is(err, context.Canceled) || got != [32]byte{} {
		t.Fatal("ignored caller cancellation", err)
	}
	digest := p.accept(t, s)
	wrong = p
	wrong.approval = other
	wrong.deny(t, s)
	if p.accept(t, s) != digest || s.CheckActivation(ctx, pin, digest) == nil {
		t.Fatal("changed the original commitment or activated a selection")
	}
}

// Exercise the second authorization check independently of the fingerprint.
// BeginIntent is normally called only with verified, authorized inputs.
func TestLockPlacementChecksAuthorityEvenWhenFingerprintMatches(t *testing.T) {
	s, p, _ := placementFixture(t)
	for _, scenario := range []string{"owner", "network", "plan", "expired", "expires-at-slot-start", "bad-signature", "unenrolled-cli", "desktop"} {
		t.Run(scenario, func(t *testing.T) {
			owner := placementOwner()
			defer clear(owner)
			wrong := p
			network, digest := p.v.Pin().Network, p.v.PlanDigest()
			expires := time.Unix(p.v.Expires(), 0)
			switch scenario {
			case "owner":
				owner = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{74}, 32))
				defer clear(owner)
			case "network":
				network = "other"
			case "plan":
				digest[0] ^= 1
			case "expired":
				expires = time.Unix(p.v.Issued(), 0)
			case "expires-at-slot-start":
				expires = expires.Add(-time.Minute)
				wrong.members[2].Slot.StartsMS = expires.UnixMilli()
			case "unenrolled-cli":
				wrong.caller = "cli-" + placementApprovalID([]byte("not paired"))
			case "desktop":
				wrong.caller = "desktop-" + placementApprovalID(bytes.Repeat([]byte{22}, 32))
				expires = expires.Add(time.Second) // distinct valid envelope
			}
			approval, err := records.SignPlan(owner, network, digest, expires)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "bad-signature" {
				approval[len(approval)-1] ^= 1
			}
			intent, err := s.BeginIntent(t.Context(), wrong.caller, scenario, p.v.PlanDigest(), placementApprovalID(approval))
			if err != nil {
				t.Fatal(err)
			}
			wrong.approval, wrong.deployment = approval, intent.ID
			for i := range wrong.members {
				wrong.members[i].Slot.Deployment = intent.ID
			}
			if _, err := routing.SelectPlacement(wrong.v, wrong.deployment, wrong.members); err != nil {
				t.Fatal("invalid fixture selection", err)
			}
			wrong.deny(t, s)
		})
	}
	p.accept(t, s)
}

func TestLockPlacementCompetingEndpointsAndRestart(t *testing.T) {
	s, p, _ := placementFixture(t)
	choices := [2]placementCase{p, p}
	choices[1].members[2].Endpoint[0] ^= 1
	var expected [2][32]byte
	for i, choice := range choices {
		var err error
		expected[i], err = routing.SelectPlacement(choice.v, choice.deployment, choice.members)
		if err != nil {
			t.Fatal(err)
		}
	}
	if expected[0] == expected[1] {
		t.Fatal("endpoint did not affect selection")
	}
	ctx := t.Context()
	var results [12][32]byte
	var errs [12]error
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := range results {
		group.Go(func() {
			<-start
			results[i], errs[i] = choices[i%2].lock(ctx, s)
		})
	}
	close(start)
	group.Wait()
	winner := 0
	if errs[0] != nil {
		winner = 1
	}
	for i, err := range errs {
		if i%2 == winner {
			if err != nil || results[i] != expected[winner] {
				t.Fatal("inconsistent retry", i, err)
			}
		} else if !errors.Is(err, ErrIntentConflict) || results[i] != [32]byte{} {
			t.Fatal("competing endpoints both accepted", i, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	if !s.Recovered() {
		t.Fatal("expected unclean restart")
	}
	choices[1-winner].deny(t, s)
	choices[winner].accept(t, s)
	changed := choices[winner]
	changed.members[0].Slot.Job += "-replacement"
	changed.deny(t, s)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	choices[winner].accept(t, s)
	choices[1-winner].deny(t, s)
}

func TestLockPlacementRejectsRollbackOnRetry(t *testing.T) {
	s, p, _ := placementFixture(t)
	ctx := t.Context()
	p.accept(t, s)
	if _, err := s.HeldLeases(ctx, time.Now().Add(time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	if got, err := p.lock(ctx, s); !errors.Is(err, ErrLeaseClock) || got != [32]byte{} {
		t.Fatal("retried despite a durable clock rollback", err)
	}
}

func TestLockPlacementRequiresCurrentIntentAndRelease(t *testing.T) {
	for _, scenario := range []string{"cancelled", "cancelled-retry", "stale", "revoked-retry", "expired-slots"} {
		t.Run(scenario, func(t *testing.T) {
			s, p, _ := placementFixture(t)
			ctx := t.Context()
			switch scenario {
			case "cancelled", "cancelled-retry":
				if scenario == "cancelled-retry" {
					p.accept(t, s)
				}
				if _, err := s.CancelIntent(ctx, p.caller, p.deployment); err != nil {
					t.Fatal(err)
				}
			case "stale":
				next := placementRelease(t, 2, p.v.Pin().Digest, p.v.Issued()+1)
				if err := s.AuthorizeRelease(ctx, next); err != nil {
					t.Fatal(err)
				}
			case "revoked-retry":
				p.accept(t, s)
				if err := s.RevokeRelease(ctx, p.v.Pin()); err != nil {
					t.Fatal(err)
				}
			case "expired-slots":
				p.members[1].Slot.EndsMS = (p.v.Issued() + 1) * 1000
			}
			p.deny(t, s)
		})
	}
}

// All messages are real signatures over disposable inputs. A receipt here
// tests the requester journal only, with no external provider or live hold.
func placementProposal(t *testing.T, requester, provider *peer.Identity, slot peer.LeaseSlot) ([]byte, []byte) {
	t.Helper()
	now := time.Now()
	offer := peer.ResourceOffer{
		Network: slot.Network, Provider: slot.Provider, Requester: slot.Requester,
		Nonce: sha256.Sum256([]byte(slot.Job)), IssuedMS: now.UnixMilli(), ExpiresMS: now.Add(12 * time.Second).UnixMilli(),
		Capacity:  peer.OfferCapacity{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: slot.StorageBytes, TrafficBytesPerSecond: slot.TrafficBytesPerSecond},
		Terms:     peer.OfferTerms{Limits: slot.Limits, WorkerMemoryBytes: slot.WorkerMemoryBytes, RetentionSeconds: 600},
		Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
	}
	signed, err := provider.SignOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := requester.ProposeLease(slot, signed, offer.Nonce, now)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := provider.AcceptLease(slot, proposal, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.VerifyLease(slot, proposal, receipt, now); err != nil {
		t.Fatal(err)
	}
	return proposal, receipt
}

func TestLockPlacementRestrictsLeaseJournal(t *testing.T) {
	s, p, ids := placementFixture(t)
	ctx := t.Context()
	k := LeaseIntent{Caller: p.caller, Deployment: p.deployment, PlanDigest: p.v.PlanDigest()}
	k.LeaseID, k.Endpoint = p.members[1].Slot.ID, p.members[1].Endpoint
	before, _ := placementProposal(t, ids[0], ids[1], p.members[1].Slot)
	if _, _, err := s.StageLease(ctx, k, before); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("staged before locking the selection", err)
	}
	p.accept(t, s)
	// Even a selected ID must first have its own exact signed proposal.
	if _, err := s.LinkLease(ctx, p.caller, p.deployment, k.LeaseID); err == nil {
		t.Fatal("direct link bypassed signed proposal")
	}
	changed := p.members[1].Slot
	changed.Job += "-substitute"
	raw, _ := placementProposal(t, ids[0], ids[1], changed)
	if _, _, err := s.StageLease(ctx, k, raw); err == nil {
		t.Fatal("changed the signed job under an approved lease ID")
	}
	var linked []string
	for i, m := range p.members {
		k.LeaseID, k.Endpoint = m.Slot.ID, m.Endpoint
		raw, receipt := placementProposal(t, ids[0], ids[i], m.Slot)
		wrong, missing := k, k
		wrong.Endpoint[0] ^= 1
		missing.Endpoint = [32]byte{}
		for _, invalid := range []LeaseIntent{wrong, missing} {
			if _, _, err := s.StageLease(ctx, invalid, raw); err == nil {
				t.Fatal("staged a proposal without the correct endpoint")
			}
		}
		if got, ack, err := s.StageLease(ctx, k, raw); err != nil || !bytes.Equal(raw, got) || len(ack) != 0 {
			t.Fatal("stage selected lease", err)
		}
		for _, invalid := range []LeaseIntent{wrong, missing} {
			if got, _, err := s.StageLease(ctx, invalid, nil); err == nil || got != nil {
				t.Fatal("allowed an unconfirmed proposal to be resent without its endpoint")
			}
		}
		for _, invalid := range []LeaseIntent{wrong, missing} {
			if err := s.ConfirmLease(ctx, invalid, raw, receipt); err == nil {
				t.Fatal("confirmed without the selected endpoint")
			}
		}
		if err := s.ConfirmLease(ctx, k, raw, receipt); err != nil {
			t.Fatal("confirm selected lease", err)
		}
		if got, ack, err := s.StageLease(ctx, missing, raw); err == nil || got != nil || ack != nil {
			t.Fatal("missed endpoint on an explicit proposal retry")
		}
		linked = append(linked, k.LeaseID)
		for _, lookup := range []LeaseIntent{k, missing} {
			if got, ack, err := s.StageLease(ctx, lookup, nil); err != nil || !bytes.Equal(raw, got) || !bytes.Equal(receipt, ack) {
				t.Fatal("lost signed lease record", err)
			}
		}
		if got, ack, err := s.StageLease(ctx, wrong, nil); err == nil || got != nil || ack != nil {
			t.Fatal("read an accepted proposal under a changed endpoint")
		}
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	p.accept(t, s)
	extra := p.members[2].Slot
	extra.ID, extra.Job, extra.Slot = "lease-4", "job-4", 4
	k.LeaseID = extra.ID
	raw, _ = placementProposal(t, ids[0], ids[2], extra)
	if _, _, err := s.StageLease(ctx, k, raw); err == nil {
		t.Fatal("staged a fourth valid signed proposal after restart")
	}
	if _, err := s.LinkLease(ctx, p.caller, p.deployment, extra.ID); err == nil {
		t.Fatal("directly linked a fourth lease after restart")
	}
	if got, ack, err := s.StageLease(ctx, k, nil); err == nil || got != nil || ack != nil {
		t.Fatal("rejected fourth proposal persisted")
	}
	got, err := s.InspectIntent(ctx, p.caller, p.deployment)
	if err != nil || got.Phase != IntentPending || got.Revision != 4 || !slices.Equal(got.Leases, linked) {
		t.Fatal("unexpected placement journal", err)
	}
}

func TestLockPlacementFailedWriteRollsBack(t *testing.T) {
	s, p, _ := placementFixture(t)
	ctx := t.Context()
	for _, trigger := range []string{
		"BEFORE INSERT ON placement_selection BEGIN SELECT RAISE(IGNORE); END",
		"AFTER INSERT ON placement_selection BEGIN UPDATE placement_selection SET members=x'01'; END",
		"BEFORE INSERT ON placement_slot WHEN NEW.ordinal=3 BEGIN SELECT RAISE(IGNORE); END",
		"AFTER INSERT ON placement_slot WHEN NEW.ordinal=3 BEGIN UPDATE placement_slot SET lease_id='substitute' WHERE ordinal=1; END",
	} {
		before := stagingClock(t, s)
		if _, err := s.db.ExecContext(ctx, "CREATE TRIGGER damage_placement "+trigger); err != nil {
			t.Fatal(err)
		}
		p.deny(t, s)
		var count int
		if err := s.db.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM placement_selection)+(SELECT COUNT(*) FROM placement_slot)").Scan(&count); err != nil ||
			count != 0 || stagingClock(t, s) != before {
			t.Fatal("failed selection left a row or advanced the clock", err)
		}
		if _, err := s.db.ExecContext(ctx, "DROP TRIGGER damage_placement"); err != nil {
			t.Fatal(err)
		}
	}
	p.accept(t, s)
}

func TestLockPlacementHistoricalReadValidatesApproval(t *testing.T) {
	s, p, _ := placementFixture(t)
	ctx := t.Context()
	p.accept(t, s)
	i, err := s.InspectIntent(ctx, p.caller, p.deployment)
	if err != nil {
		t.Fatal(err)
	}
	q := statedb.New(s.db)
	if members, err := readSelection(ctx, q, i, false); err != nil || members == nil || !slices.Equal(members, p.members[:]) {
		t.Fatal("cannot read persisted selection", err)
	}
	owner := placementOwner()
	defer clear(owner)
	alternative, err := records.SignPlan(owner, p.v.Pin().Network, p.v.PlanDigest(), time.Unix(p.v.Expires(), 0))
	if err != nil || bytes.Equal(p.approval, alternative) {
		t.Fatal("expected a different approval", err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE placement_selection SET plan_approval=? WHERE deployment_id=?", alternative, p.deployment); err != nil {
		t.Fatal(err)
	}
	for _, live := range []bool{false, true} {
		if got, err := readSelection(ctx, q, i, live); err == nil || got != nil {
			t.Fatal("accepted a substituted approval", live)
		}
	}
}

func TestLockPlacementSchemaLossRejectsReopen(t *testing.T) {
	for name, ddl := range map[string]string{
		"missing-table":    "DROP TABLE placement_selection",
		"missing-approval": "ALTER TABLE placement_selection DROP COLUMN plan_approval",
		"wrong-key":        "ALTER TABLE placement_selection RENAME COLUMN deployment_id TO misplaced",
		"missing-slots":    "DROP TABLE placement_slot",
		"wrong-slot-key":   "ALTER TABLE placement_slot RENAME COLUMN lease_id TO misplaced",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, dir := t.Context(), privateDir(t)
			s := mustOpen(t, dir)
			if _, err := s.db.ExecContext(ctx, ddl); err != nil {
				t.Fatal(err)
			}
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			db, err := Open(ctx, dir)
			if db != nil {
				_ = db.Close()
			}
			if db != nil || !errors.Is(err, ErrState) {
				t.Fatal("reopened incomplete selection journal", err)
			}
		})
	}
}

// Begin a second deployment under the same enrolled caller and owner. Its
// distinct approval must not confer the first deployment's lease identifiers.
func anotherPlacement(t *testing.T, s *Store, p placementCase, expires time.Time) placementCase {
	t.Helper()
	owner := placementOwner()
	defer clear(owner)
	approval, err := records.SignPlan(owner, p.v.Pin().Network, p.v.PlanDigest(), expires)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := s.BeginIntent(t.Context(), p.caller, "another", p.v.PlanDigest(), placementApprovalID(approval))
	if err != nil || intent.ID == p.deployment {
		t.Fatal("expected a second deployment", err)
	}
	p.approval, p.deployment = approval, intent.ID
	for i := range p.members {
		slot := &p.members[i].Slot
		slot.Deployment = intent.ID
		slot.ID = "other-" + slot.ID
	}
	return p
}

func TestLockPlacementOriginalApprovalStartBoundary(t *testing.T) {
	s, first, _ := placementFixture(t)
	expires := time.Unix(first.v.Expires()-60, 0)
	p := anotherPlacement(t, s, first, expires)
	// All leases fit the release. The common start must also precede
	// the original plan deadline, which is signed in whole seconds.
	for _, delay := range []int64{1, 0} {
		p.members[1].Slot.StartsMS = expires.UnixMilli() + delay
		if got, err := p.lock(t.Context(), s); !errors.Is(err, ErrIntentConflict) || got != [32]byte{} {
			t.Fatal("no authorized common start", delay, err)
		}
	}
	p.members[1].Slot.StartsMS = expires.UnixMilli() - 1
	p.accept(t, s)
}

func TestLockPlacementLeaseIDCollisionSurvivesCancellation(t *testing.T) {
	s, first, _ := placementFixture(t)
	second := anotherPlacement(t, s, first, time.Unix(first.v.Expires(), 0))
	// Both deployments initially claim the same third ID. Exactly one
	// selection must persist and the other must leave no partial claims.
	choices := [2]placementCase{first, second}
	choices[1].members[2].Slot.ID = choices[0].members[2].Slot.ID
	ctx := t.Context()
	start := make(chan struct{})
	var wg sync.WaitGroup
	var errs [2]error
	for j := range choices {
		wg.Go(func() {
			<-start
			_, errs[j] = choices[j].lock(ctx, s)
		})
	}
	close(start)
	wg.Wait()
	winner := 0
	if errs[0] != nil {
		winner = 1
	}
	if errs[winner] != nil || !errors.Is(errs[1-winner], ErrIntentConflict) {
		t.Fatal("expected a single lease ID owner", errs)
	}
	won, lost := choices[winner], choices[1-winner]
	if slots, err := statedb.New(s.db).SelectionSlots(ctx, lost.deployment); err != nil || len(slots) != 0 {
		t.Fatal("partial claims survived the collision", err)
	}
	won.accept(t, s)
	if _, err := s.CancelIntent(ctx, won.caller, won.deployment); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	lost.deny(t, s)
	lost.members[2].Slot.ID = won.members[0].Slot.ID
	lost.deny(t, s) // prior ID in a different ordinal
	lost.members[2].Slot.ID = "replacement"
	lost.accept(t, s)
}

func TestLockPlacementRejectsPreexistingLeaseHistory(t *testing.T) {
	for _, table := range []string{"requester", "deployment", "provider"} {
		t.Run(table, func(t *testing.T) {
			s, previous, ids := placementFixture(t)
			ctx := t.Context()
			p := anotherPlacement(t, s, previous, time.Unix(previous.v.Expires(), 0))
			slot := previous.members[2].Slot
			p.members[2].Slot.ID = slot.ID
			// Simulate older on-disk records written before selection locks.
			q := statedb.New(s.db)
			switch table {
			case "requester":
				raw, _ := placementProposal(t, ids[0], ids[2], slot)
				if n, err := q.StageRequesterLease(ctx, statedb.StageRequesterLeaseParams{
					DeploymentID: previous.deployment, LeaseID: slot.ID, Proposal: raw,
				}); err != nil || n != 1 {
					t.Fatal("seed requester record", err)
				}
			case "deployment":
				if n, err := q.InsertLease(ctx, statedb.InsertLeaseParams{
					DeploymentID: previous.deployment, LeaseID: slot.ID, Ordinal: 1,
				}); err != nil || n != 1 {
					t.Fatal("seed linked lease", err)
				}
				if n, err := q.AdvanceLeaseRevision(ctx, statedb.AdvanceLeaseRevisionParams{
					DeploymentID: previous.deployment, Caller: previous.caller, Revision: 1,
				}); err != nil || n != 1 {
					t.Fatal("advance intent", err)
				}
			case "provider":
				_, _, l := hybridFixture(t, 0, 5*time.Minute)
				p.members[2].Slot.ID = l.ID
				if err := s.HoldLease(ctx, l, l.Reserved); err != nil {
					t.Fatal(err)
				}
				if err := s.ReleaseLease(ctx, l.ID, l.Receipt, l.AcceptedMS); err != nil {
					t.Fatal(err)
				}
			}
			if got, err := p.lock(ctx, s); !errors.Is(err, ErrIntentConflict) || got != [32]byte{} {
				t.Fatal("accepted a historical ID", err)
			}
			p.members[2].Slot.ID = "unique"
			p.accept(t, s)
		})
	}
}

type placementLaunch struct {
	schedule    routing.Schedule
	leases      [3]routing.LeaseEvidence
	raw, signed []byte
	digest      [32]byte
}

// Persist a real local hold and seed the final SQLite launch with disposable
// owner and peer signatures. No live probes or remote providers are involved.
func recordPlacementLaunch(t *testing.T, s *Store, p placementCase, ids [3]*peer.Identity) placementLaunch {
	t.Helper()
	return recordPlacementLaunchUntil(t, s, p, ids, p.v.Expires()*1000)
}

func stagePlacementLaunch(t *testing.T, s *Store, p placementCase, ids [3]*peer.Identity, expiresMS int64) placementLaunch {
	t.Helper()
	ctx := t.Context()
	local, hold := stageHybrid(t, s, p, ids[0])
	if err := s.HoldLease(ctx, hold, hold.Reserved); err != nil {
		t.Fatal(err)
	}
	a := placementLaunch{schedule: routing.Schedule{
		Release: p.v.Pin(), Plan: p.v.PlanDigest(), Deployment: p.deployment,
		ExpiresMS: expiresMS,
	}}
	for j, m := range p.members {
		k, proposal, receipt := local, hold.Proposal, hold.Receipt
		if j > 0 {
			k.LeaseID, k.Endpoint = m.Slot.ID, m.Endpoint
			proposal, receipt = placementProposal(t, ids[0], ids[j], m.Slot)
			if _, _, err := s.StageLease(ctx, k, proposal); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.ConfirmLease(ctx, k, proposal, receipt); err != nil {
			t.Fatal(err)
		}
		a.leases[j] = routing.LeaseEvidence{Proposal: proposal, Receipt: receipt}
		a.schedule.Members = append(a.schedule.Members, routing.Member{
			Slot: m.Slot, Receipt: sha256.Sum256(receipt), Endpoint: m.Endpoint,
		})
	}
	a.schedule.IssuedMS = time.Now().UnixMilli()
	raw, err := routing.Payload(p.v, a.schedule)
	if err != nil {
		t.Fatal(err)
	}
	a.raw, a.digest = raw, sha256.Sum256(raw)
	return a
}

func (a *placementLaunch) sign(t *testing.T, p placementCase, evidence [32]byte) {
	t.Helper()
	body, err := records.DecodeUnsigned[map[int]any](a.raw)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := records.Canonical(map[int]any{
		1: "bunker/paper-launch-approval", 2: 1, 3: body, 4: a.digest, 5: evidence,
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := placementOwner()
	defer clear(owner)
	a.signed, err = records.Seal(owner, approval)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := routing.Verify(t.Context(), p.v, a.schedule, a.digest, a.signed, time.Now()); err != nil {
		t.Fatal("invalid activation fixture", err)
	}
}

func recordPlacementLaunchUntil(t *testing.T, s *Store, p placementCase, ids [3]*peer.Identity, expiresMS int64) placementLaunch {
	t.Helper()
	ctx := t.Context()
	a := stagePlacementLaunch(t, s, p, ids, expiresMS)
	a.sign(t, p, sha256.Sum256([]byte("disposable evidence")))
	q := statedb.New(s.db)
	if err := q.SaveLaunchProposal(ctx, statedb.SaveLaunchProposalParams{
		DeploymentID: p.deployment, Digest: a.digest[:], Schedule: a.raw,
	}); err != nil {
		t.Fatal(err)
	}
	if _, got, err := s.PreparedLaunch(ctx, p.caller, p.deployment, p.v); err != nil || got != a.digest {
		t.Fatal("could not review the fresh proposal", err)
	}
	if err := q.RecordLaunch(ctx, statedb.RecordLaunchParams{DeploymentID: p.deployment, Envelope: a.signed}); err != nil {
		t.Fatal(err)
	}
	if err := s.PinActivation(ctx, p.v.Pin(), a.digest); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestLockPlacementHistoricalReadAfterPlanExpiry(t *testing.T) {
	s, first, ids := placementFixture(t)
	ctx := t.Context()
	// Plan times are whole seconds. Allow at least two seconds for local
	// signatures and SQLite, then wait once for the real exclusive deadline.
	expires := time.Unix(time.Now().Unix()+3, 0)
	p := anotherPlacement(t, s, first, expires)
	a := recordPlacementLaunch(t, s, p, ids)
	selection, err := routing.SelectPlacement(p.v, p.deployment, p.members)
	if err != nil {
		t.Fatal(err)
	}
	if !time.Now().Before(expires) {
		t.Fatal("fixture setup exceeded the original plan lifetime")
	}
	timer := time.NewTimer(time.Until(expires))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	pin := p.v.Pin()
	if err := records.VerifyPlan(p.approval, pin.Owner[:], pin.Network, p.v.PlanDigest(), time.Now()); !errors.Is(err, records.ErrExpired) {
		t.Fatal("original plan still live", err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, s.dir)
	p.deny(t, s)
	for j, m := range p.members {
		k := LeaseIntent{Caller: p.caller, Deployment: p.deployment, PlanDigest: p.v.PlanDigest(), LeaseID: m.Slot.ID, Endpoint: m.Endpoint}
		e := a.leases[j]
		for _, raw := range [][]byte{nil, e.Proposal} {
			if got, ack, err := s.StageLease(ctx, k, raw); err == nil || got != nil || ack != nil {
				t.Fatal("expired plan authorized outbound work")
			}
		}
		if err := s.ConfirmLease(ctx, k, e.Proposal, e.Receipt); err == nil {
			t.Fatal("expired plan authorized another confirmation")
		}
	}

	// Historical reads supply no dial target and never resend a proposal.
	check := func(ok bool) {
		t.Helper()
		if ok {
			p.checkCommitted(t, s, selection, a)
		} else {
			p.rejectCommitted(t, ctx, s, selection)
		}
		for j, m := range p.members {
			k := LeaseIntent{Caller: p.caller, Deployment: p.deployment, PlanDigest: p.v.PlanDigest(), LeaseID: m.Slot.ID}
			got, ack, err := s.StageLease(ctx, k, nil)
			if ok {
				if err != nil || !bytes.Equal(got, a.leases[j].Proposal) || !bytes.Equal(ack, a.leases[j].Receipt) {
					t.Fatal("lost committed receipt", j, err)
				}
			} else if err == nil || got != nil || ack != nil {
				t.Fatal("returned receipt under invalid activation", j)
			}
		}
		raw, err := s.RecoverLaunch(ctx, p.caller, p.deployment, p.v, a.digest)
		if ok && (err != nil || !bytes.Equal(raw, a.signed)) || !ok && (err == nil || raw != nil) {
			t.Fatal("incorrect launch recovery", ok, err)
		}
	}
	check(true)
	change := func(query string, args ...any) {
		t.Helper()
		result, err := s.db.ExecContext(ctx, query, args...)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			t.Fatal("expected to change exactly one fixture row", n, err)
		}
	}
	change("DELETE FROM launch WHERE deployment_id=?", p.deployment)
	check(false)
	if _, digest, err := s.PreparedLaunch(ctx, p.caller, p.deployment, p.v); err == nil || digest != [32]byte{} {
		t.Fatal("an unsigned proposal extended the original plan")
	}
	change("INSERT INTO launch(deployment_id, envelope) VALUES (?,?)", p.deployment, a.signed)
	for _, fault := range []struct {
		query     string
		bad, good []byte
	}{
		{"UPDATE release_head SET activation=?", nil, a.digest[:]},
		{"UPDATE launch SET envelope=?", []byte{1}, a.signed},
		{"UPDATE launch_proposal SET schedule=?", []byte{1}, a.raw},
		{"UPDATE placement_selection SET plan_approval=?", first.approval, p.approval},
	} {
		change(fault.query, fault.bad)
		check(false)
		change(fault.query, fault.good)
	}
	check(true)
	// Obtain a second, cryptographically valid countersignature on the
	// same proposal. Only the exact receipt in the signed schedule is valid.
	for j, m := range p.members {
		e := a.leases[j]
		ack, err := peer.VerifyLease(m.Slot, e.Proposal, e.Receipt, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		other, err := ids[j].AcceptLease(m.Slot, e.Proposal, time.UnixMilli(ack.AcceptedMS+1))
		if err != nil || bytes.Equal(other, e.Receipt) {
			t.Fatal("expected distinct countersignature", err)
		}
		if _, err := peer.VerifyLease(m.Slot, e.Proposal, other, time.Now()); err != nil {
			t.Fatal("invalid alternate signature", err)
		}
		const update = "UPDATE requester_lease SET receipt=? WHERE lease_id=?"
		change(update, other, m.Slot.ID)
		check(false)
		change(update, nil, m.Slot.ID)
		check(false)
		change(update, e.Receipt, m.Slot.ID)
	}
	check(true)
	if _, err := s.HeldLeases(ctx, time.Now().Add(time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	check(false)
}
