//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

type requesterResume struct {
	placementCase
	selection, activation [32]byte
	raw, signed           []byte
	skew                  time.Duration
}

func (r requesterResume) open(ctx context.Context, dir string) (*Store, error) {
	return OpenCommittedRequester(ctx, dir, r.deployment, r.selection, r.v, r.skew, r.activation, r.signed)
}

func (r requesterResume) deny(t *testing.T, dir string) {
	t.Helper()
	got, err := r.open(t.Context(), dir)
	if got != nil {
		_ = got.Close()
		t.Fatal("opened an unauthorized requester")
	}
	if !errors.Is(err, ErrStagingSlot) {
		t.Fatal("lost staging denial", err)
	}
}

// Exercise the journal with disposable signed decisions. These test
// identities attest to fixture observations, with no workers or sockets.
func (r requesterResume) sign(t *testing.T, evidence [32]byte) []byte {
	t.Helper()
	body, err := records.DecodeUnsigned[map[int]any](r.raw)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := records.Canonical(map[int]any{
		1: "bunker/paper-launch-approval", 2: body[2], 3: body, 4: r.activation, 5: evidence,
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := placementOwner()
	defer clear(owner)
	signed, err := records.Seal(owner, payload)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func fixedResume(t *testing.T, commit bool) (*Store, requesterResume) {
	t.Helper()
	s, p, ids := placementFixture(t)
	r := requesterResume{placementCase: p, selection: p.accept(t, s)}
	a := stagePlacementLaunch(t, s, p, ids, p.v.Expires()*1000)
	review := a.review(t, s, p, ids)
	r.activation, r.raw, r.signed = a.digest, a.raw, a.signed
	if _, err := s.PrepareLaunch(t.Context(), p.caller, review, r.activation); err != nil {
		t.Fatal(err)
	}
	if commit {
		if err := s.CommitLaunch(t.Context(), p.caller, review, r.activation, r.signed); err != nil {
			t.Fatal(err)
		}
	}
	return s, r
}

func standbyReview(t *testing.T, cut time.Time) (*Store, requesterResume, routing.HandoverReview) {
	t.Helper()
	ctx := t.Context()
	s, p, members, ids := handoverFixture(t)
	if !cut.IsZero() {
		members[0].Slot.EndsMS, members[3].Slot.StartsMS = cut.UnixMilli(), cut.UnixMilli()
	}
	p.members[0] = members[0]
	selection, err := s.LockHandover(ctx, p.caller, p.deployment, p.v, p.approval, members)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AuthorizePlacement(ctx, p.caller, p.deployment, selection, p.v, release.History{}); err != nil {
		t.Fatal(err)
	}
	plan := routing.Schedule{Release: p.v.Pin(), Plan: p.v.PlanDigest(), Deployment: p.deployment, ExpiresMS: p.v.Expires() * 1000}
	for j, m := range members {
		k := LeaseIntent{Caller: p.caller, Deployment: p.deployment, LeaseID: m.Slot.ID, PlanDigest: p.v.PlanDigest(), Endpoint: m.Endpoint}
		proposal, receipt := placementProposal(t, ids[0], ids[j], m.Slot)
		if _, _, err := s.StageLease(ctx, k, proposal); err != nil {
			t.Fatal(err)
		}
		if j == 0 {
			request, err := peer.OpenLeaseRequest(proposal, ids[0].Public())
			if err != nil {
				t.Fatal(err)
			}
			accepted := time.Now()
			receipt, err = ids[0].AcceptLease(m.Slot, proposal, accepted)
			if err != nil {
				t.Fatal(err)
			}
			h := hybridRecord(m.Slot, request.OfferHash, accepted.UnixMilli(), routing.LeaseEvidence{Proposal: proposal, Receipt: receipt})
			if err := s.HoldLease(ctx, h, h.Reserved); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.ConfirmLease(ctx, k, proposal, receipt); err != nil {
			t.Fatal(err)
		}
		plan.Members = append(plan.Members, routing.Member{Slot: m.Slot, Endpoint: m.Endpoint, Receipt: sha256.Sum256(receipt)})
	}
	plan.IssuedMS = time.Now().UnixMilli()
	var claims [3]routing.Claims
	for j := range claims {
		m := plan.Members[j]
		probe := peer.Probe{Slot: m.Slot, Receipt: m.Receipt, Endpoint: m.Endpoint, Challenge: [32]byte{byte(j + 1)}, IssuedMS: plan.IssuedMS}
		ready, err := ids[j].SignReadiness(probe, []byte("p002\np003"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		claims[j].Ready = routing.Observation{Probe: probe, Signed: ready}
		if j > 0 {
			probe.Challenge[1] = 1
			retained, err := ids[j].SignRetention(probe, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			claims[j].Retained = routing.Observation{Probe: probe, Signed: retained}
		}
	}
	_, _, approval := signedPlacementRelease(t, 1, [32]byte{}, p.v.Issued())
	review, err := s.ReviewHandover(ctx, p.caller, p.v, approval, plan, claims)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := review.Proposal()
	if err != nil {
		t.Fatal(err)
	}
	r := requesterResume{placementCase: p, selection: selection, activation: review.Digest(), raw: raw, skew: time.Millisecond}
	return s, r, review
}

func standbyResume(t *testing.T, commit bool, cut time.Time) (*Store, requesterResume) {
	t.Helper()
	ctx := t.Context()
	s, r, review := standbyReview(t, cut)
	packet, err := s.PrepareHandover(ctx, r.caller, review, r.activation, r.skew)
	if err != nil {
		t.Fatal(err)
	}
	r.signed = r.sign(t, sha256.Sum256(packet))
	if commit {
		if err := s.CommitHandover(ctx, r.caller, review, r.activation, r.signed, r.skew); err != nil {
			t.Fatal(err)
		}
	}
	return s, r
}

func resumeFixture(t *testing.T, profile string, commit bool) (*Store, requesterResume) {
	t.Helper()
	if profile == "v1" {
		return fixedResume(t, commit)
	}
	return standbyResume(t, commit, time.Time{})
}

// Even a rolled-back clock write would increment SQLite's connection
// change count. Check it on the same connection as the journal read.
func TestCommittedRequesterReadOnly(t *testing.T) {
	for _, profile := range []string{"v1", "v2"} {
		t.Run(profile, func(t *testing.T) {
			ctx := t.Context()
			s, r := resumeFixture(t, profile, true)
			tx, err := s.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			changes := func() int64 {
				t.Helper()
				var n int64
				if err := tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := changes()
			decision, err := readCommitted(ctx, statedb.New(tx), r.deployment, r.selection, r.v, profile == "v2", r.skew)
			if err != nil || decision.activation != r.activation || !bytes.Equal(decision.approval, r.signed) {
				t.Fatal("lost the exact decision", err)
			}
			if changes() != before {
				t.Fatal("preflight attempted a write")
			}
		})
	}
}

func TestOpenCommittedRequesterExactDecision(t *testing.T) {
	for _, profile := range []string{"v1", "v2"} {
		t.Run(profile, func(t *testing.T) {
			ctx := t.Context()
			s, r := resumeFixture(t, profile, true)
			before, clock := s.Generation(), stagingClock(t, s)
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			stopped, cancel := context.WithCancel(ctx)
			cancel()
			if got, err := r.open(stopped, s.dir); got != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("cancelled open", err)
			}
			// A second valid owner signature over the same schedule can
			// carry a different evidence hash. Digest comparison alone fails.
			other := r
			other.signed = r.sign(t, sha256.Sum256([]byte("alternate evidence")))
			if _, err := routing.RecoverWithSkew(ctx, r.v, r.activation, other.signed, time.Now(), r.skew); err != nil || bytes.Equal(r.signed, other.signed) {
				t.Fatal("invalid alternate approval", err)
			}
			other.deny(t, s.dir)
			for _, mutate := range []func(*requesterResume){
				func(w *requesterResume) { w.selection[0] ^= 1 },
				func(w *requesterResume) { w.activation[0] ^= 1 },
				func(w *requesterResume) { w.activation = [32]byte{} },
				func(w *requesterResume) { w.deployment = "dep-00000000000000000000000000000000" },
				func(w *requesterResume) { w.signed = nil },
				func(w *requesterResume) { w.skew = -time.Millisecond },
				func(w *requesterResume) { w.skew = time.Millisecond - w.skew },
			} {
				wrong := r
				mutate(&wrong)
				wrong.deny(t, s.dir)
			}
			for _, recovered := range []bool{false, true} {
				next, err := r.open(ctx, s.dir)
				if err != nil {
					t.Fatal(err)
				}
				before++
				if next.Generation() != before || next.Recovered() != recovered || stagingClock(t, next) != clock {
					t.Fatal("preflight changed lifecycle or durable clock")
				}
				if err := next.Close(); err != nil {
					t.Fatal(err)
				}
				other.deny(t, s.dir)
			}
		})
	}
}

func TestOpenCommittedRequesterRejectsJournal(t *testing.T) {
	for _, profile := range []string{"v1", "v2"} {
		for _, fault := range []string{"prepared", "cancelled", "withdrawn", "invalid approval", "missing envelope", "other activation", "clock rollback", "lost receipt"} {
			t.Run(profile+"/"+fault, func(t *testing.T) {
				ctx := t.Context()
				s, r := resumeFixture(t, profile, fault != "prepared")
				modify := func(sql string, args ...any) {
					t.Helper()
					result, err := s.db.ExecContext(ctx, sql, args...)
					if err != nil {
						t.Fatal(err)
					}
					if n, err := result.RowsAffected(); n != 1 || err != nil {
						t.Fatal("failed to inject journal fault", err)
					}
				}
				switch fault {
				case "cancelled":
					if _, err := s.CancelIntent(ctx, r.caller, r.deployment); err != nil {
						t.Fatal(err)
					}
				case "withdrawn":
					modify("UPDATE provider_lease SET phase='released'")
				case "invalid approval":
					r.signed[len(r.signed)-1] ^= 1
					modify("UPDATE launch SET envelope=?", r.signed)
				case "missing envelope":
					modify("DELETE FROM launch")
				case "other activation":
					modify("UPDATE release_head SET activation=randomblob(32)")
				case "clock rollback":
					modify("UPDATE provider_lease_clock SET observed_ms=observed_ms+86400000")
				case "lost receipt":
					lease := "lease-3"
					if profile == "v2" {
						lease = "lease-spare"
					}
					modify("UPDATE requester_lease SET receipt=x'01' WHERE lease_id=?", lease)
				}
				before, clock := s.Generation(), stagingClock(t, s)
				if err := s.Shutdown(ctx); err != nil {
					t.Fatal(err)
				}
				r.deny(t, s.dir)
				next := mustOpen(t, s.dir)
				if next.Generation() != before+1 || next.Recovered() || stagingClock(t, next) != clock {
					t.Fatal("rejected resume changed lifecycle or durable clock")
				}
			})
		}
	}
}

func TestOpenCommittedRequesterHandoverDeadline(t *testing.T) {
	ctx := t.Context()
	cut := time.Now().Add(2 * time.Second)
	s, r := standbyResume(t, true, cut)
	pin := RejoinPin{Deployment: r.deployment, Selection: r.selection, Activation: r.activation, Release: r.v, Skew: r.skew}
	if _, err := s.RejoinHandover(ctx, pin); err == nil {
		t.Fatal("D is not eligible yet")
	}
	if _, _, _, _, err := s.LoadCommittedHandover(ctx, r.deployment, r.selection, r.v, r.skew); err != nil {
		t.Fatal("live slot A", err)
	}
	before, clock := s.Generation(), stagingClock(t, s)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(time.Until(cut.Add(r.skew)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-timer.C:
	}
	r.deny(t, s.dir)
	for _, change := range []func(*RejoinPin){
		func(p *RejoinPin) { p.Selection[0] ^= 1 },
		func(p *RejoinPin) { p.Activation[0] ^= 1 },
		func(p *RejoinPin) { p.Skew = 0 },
	} {
		bad := pin
		change(&bad)
		if got, err := OpenRejoiningRequester(ctx, s.dir, bad); err == nil {
			got.Close()
			t.Fatal("rejoined without exact pins and clock bound")
		}
	}
	next, err := OpenRejoiningRequester(ctx, s.dir, pin)
	if err != nil {
		t.Fatal("returning requester", err)
	}
	defer next.Close()
	if next.Generation() != before+1 || next.Recovered() || stagingClock(t, next) != clock {
		t.Fatal("expired hybrid changed boot state")
	}
	if raw, err := next.RecoverHandover(ctx, r.caller, r.deployment, r.v, r.activation, r.skew); err != nil || !bytes.Equal(raw, r.signed) {
		t.Fatal("lost historical decision", err)
	}
	if raw, err := next.RejoinHandover(ctx, pin); err != nil || !bytes.Equal(raw, r.signed) || stagingClock(t, next) < cut.UnixMilli() {
		t.Fatal("failed to fence expired A", err)
	}
	if _, _, _, _, err := next.LoadCommittedHandover(ctx, r.deployment, r.selection, r.v, r.skew); err == nil {
		t.Fatal("rejoin revived A")
	}
	if _, err := next.db.ExecContext(ctx, "UPDATE requester_lease SET receipt=x'01' WHERE lease_id='lease-spare'"); err != nil {
		t.Fatal(err)
	}
	if raw, err := next.RejoinHandover(ctx, pin); err == nil || raw != nil {
		t.Fatal("rejoin accepted altered D receipt")
	}
}
