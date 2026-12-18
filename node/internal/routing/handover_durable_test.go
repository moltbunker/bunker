//go:build darwin || linux

package routing_test

import (
	"crypto/sha256"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"bunker.local/node/internal/routing"
)

func handoverReceipts(s routing.Schedule) [4][32]byte {
	var receipts [4][32]byte
	for i, m := range s.Members {
		receipts[i] = m.Receipt
	}
	return receipts
}

func TestHandoverCommittedDecision(t *testing.T) {
	v, s, _ := handoverFixture(t)
	members, receipts := handoverSelection(s), handoverReceipts(s)
	selection, err := routing.SelectHandover(v, s.Deployment, members)
	must(t, err)
	raw := canonical(t, handoverWire(s))
	digest, signed := handoverApproval(t, s)
	start, cut, end := time.UnixMilli(s.IssuedMS), time.UnixMilli(cutMS), time.UnixMilli(s.ExpiresMS)
	for _, now := range []time.Time{start, cut.Add(-1), cut, cut.Add(1), end.Add(-1)} {
		restored, err := routing.RestoreHandoverProposal(v, digest, raw, now)
		must(t, err)
		if !reflect.DeepEqual(restored, s) {
			t.Fatal("restored a different proposal")
		}
		clear(restored.Members)
		must(t, routing.CheckHandoverApproval(signed, s.Deployment, selection, digest, now))
		if !routing.MatchesSelectedHandover(s.Release, s.Plan, s.Deployment, members, receipts, digest, signed, now) {
			t.Fatal("lost original selection", now)
		}
	}
	for _, now := range []time.Time{start.Add(-1), end, end.Add(time.Hour)} {
		if _, err := routing.RestoreHandoverProposal(v, digest, raw, now); !errors.Is(err, routing.ErrInvalid) {
			t.Fatal("recovered inactive proposal", now, err)
		}
		if routing.MatchesSelectedHandover(s.Release, s.Plan, s.Deployment, members, receipts, digest, signed, now) ||
			!errors.Is(routing.CheckHandoverApproval(signed, s.Deployment, selection, digest, now), routing.ErrInvalid) {
			t.Fatal("accepted inactive approval", now)
		}
	}
	for i := range members {
		changed, stale := members, receipts
		changed[i].Endpoint[0] ^= 1
		stale[i][0] ^= 1
		if routing.MatchesHandoverSelection(selection, s.Release, s.Plan, s.Deployment, changed) ||
			routing.MatchesSelectedHandover(s.Release, s.Plan, s.Deployment, changed, receipts, digest, signed, cut) ||
			routing.MatchesSelectedHandover(s.Release, s.Plan, s.Deployment, members, stale, digest, signed, cut) {
			t.Fatal("contact or receipt substitution", i)
		}
	}
	if _, err := routing.RestoreProposal(v, digest, raw, cut); err == nil ||
		routing.CheckLaunchApproval(signed, s.Deployment, selection, digest, cut) == nil ||
		routing.MatchesSelectedLaunch(s.Release, s.Plan, s.Deployment, [3]routing.SelectionMember(members[:3]), [3][32]byte(receipts[:3]), digest, signed, cut) {
		t.Fatal("v1 accepted a v2 journal")
	}
	if _, err := routing.RestoreHandoverProposal(v, selection, raw, cut); err == nil ||
		routing.CheckHandoverApproval(signed, s.Deployment, digest, digest, cut) == nil ||
		routing.CheckHandoverApproval(signed, s.Deployment, selection, selection, cut) == nil ||
		routing.CheckHandoverApproval(signed, "other", selection, digest, cut) == nil {
		t.Fatal("independent pins were ignored")
	}
	_, fixed := fixture(t, plan(t), component)
	legacy := canonical(t, wire(fixed))
	for _, malformed := range [][]byte{nil, raw[:len(raw)-1], append(slices.Clone(raw), 0), make([]byte, routing.MaxEnvelope-255), legacy} {
		if _, err := routing.RestoreHandoverProposal(v, sha256.Sum256(malformed), malformed, cut); !errors.Is(err, routing.ErrInvalid) {
			t.Fatal("restored malformed or v1 schedule", err)
		}
	}
	_, env := handoverEnvelope(t, handoverWire(s), [32]byte{99})
	for _, malformed := range [][]byte{nil, append(slices.Clone(signed), 0), signed[:len(signed)-1], make([]byte, routing.MaxEnvelope+1), seal(t, 6, canonical(t, env)), signedApproval(t, 1, wire(fixed))} {
		if routing.CheckHandoverApproval(malformed, s.Deployment, selection, digest, cut) == nil ||
			routing.MatchesSelectedHandover(s.Release, s.Plan, s.Deployment, members, receipts, digest, malformed, cut) {
			t.Fatal("accepted malformed or foreign approval")
		}
	}
}

func TestHandoverJournalWithMatchingInvalidPins(t *testing.T) {
	v, original, _ := handoverFixture(t)
	for name, edit := range map[string]func(*routing.Schedule){
		"overlap":           func(s *routing.Schedule) { s.Members[3].Slot.StartsMS-- },
		"gap":               func(s *routing.Schedule) { s.Members[3].Slot.StartsMS++ },
		"late":              func(s *routing.Schedule) { s.IssuedMS = cutMS },
		"truncated":         func(s *routing.Schedule) { s.ExpiresMS = cutMS },
		"short C":           func(s *routing.Schedule) { s.Members[2].Slot.EndsMS = s.ExpiresMS - 1 },
		"duplicate receipt": func(s *routing.Schedule) { s.Members[3].Receipt = s.Members[1].Receipt },
		"repeated provider": func(s *routing.Schedule) { s.Members[3].Slot.Provider = s.Members[1].Slot.Provider },
		"plan":              func(s *routing.Schedule) { s.Plan[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			s := original
			s.Members = slices.Clone(original.Members)
			edit(&s)
			now := time.UnixMilli(s.IssuedMS)
			raw := canonical(t, handoverWire(s))
			digest, signed := handoverApproval(t, s)
			members := handoverSelection(s)
			body := handoverWire(s)
			body[1], body[10] = "bunker/paper-selection", members
			delete(body, 11)
			delete(body, 12)
			pin := sha256.Sum256(canonical(t, body))
			if _, err := routing.RestoreHandoverProposal(v, digest, raw, now); !errors.Is(err, routing.ErrInvalid) ||
				routing.CheckHandoverApproval(signed, s.Deployment, pin, digest, now) == nil ||
				routing.MatchesSelectedHandover(s.Release, s.Plan, s.Deployment, members, handoverReceipts(s), digest, signed, now) {
				t.Fatal("signature and matching pins accepted an invalid schedule")
			}
		})
	}
}

func TestInspectStandbyEvidence(t *testing.T) {
	v, s, release := handoverFixture(t)
	s.IssuedMS = launchMS
	now := time.UnixMilli(launchMS)
	leases, claims, packet := handoverEvidence(t, v, &s, release)
	selection, err := routing.SelectHandover(v, s.Deployment, handoverSelection(s))
	must(t, err)
	raw := canonical(t, handoverWire(s))
	digest := sha256.Sum256(raw)
	inspect := func(packet []byte) (routing.LaunchSummary, error) {
		return routing.InspectHandoverPacket(packet, s.Deployment, selection, digest, now)
	}
	summary, err := inspect(packet)
	must(t, err)
	if summary.RecoveryOnly || summary.ValidUntilMS != cutMS {
		t.Fatal(summary)
	}
	if _, err := routing.InspectLaunchPacket(packet, s.Deployment, selection, digest, now); err == nil {
		t.Fatal("legacy inspection accepted handover packet")
	}
	deny := func(packet []byte) {
		t.Helper()
		if got, err := inspect(packet); !errors.Is(err, routing.ErrInvalid) || got != (routing.LaunchSummary{}) {
			t.Fatal("accepted invalid packet", err)
		}
	}
	deny(nil)
	deny(make([]byte, 32769))
	deny(append(slices.Clone(packet), 0))
	fixed := launchProof(t, nil)
	deny(fixed.packet)
	for _, invalid := range []struct {
		index, key int
		replace    []byte
	}{
		{3, 1, leases[1].Proposal}, {3, 2, leases[2].Receipt},
		{3, 3, nil}, {3, 4, nil}, {3, 3, claims[1].Ready.Signed}, {3, 4, claims[1].Retained.Signed},
		{1, 3, []byte{}}, {2, 4, []byte{}},
	} {
		var evidence [4]map[int][]byte
		for i, l := range leases {
			evidence[i] = map[int][]byte{1: l.Proposal, 2: l.Receipt, 3: []byte{}, 4: []byte{}}
			if i == 1 || i == 2 {
				evidence[i][3], evidence[i][4] = claims[i].Ready.Signed, claims[i].Retained.Signed
			}
		}
		evidence[invalid.index][invalid.key] = invalid.replace
		deny(canonical(t, map[int]any{1: "bunker/paper-launch", 2: 2, 3: release, 4: raw, 5: evidence}))
	}
	// The same schedule can have fresh observations after its original
	// issue, but only the owner journal can establish recovery authority.
	s.IssuedMS = probeMS - 1
	_, _, packet = handoverEvidence(t, v, &s, release)
	digest = sha256.Sum256(canonical(t, handoverWire(s)))
	summary, err = inspect(packet)
	must(t, err)
	if !summary.RecoveryOnly {
		t.Fatal("fresh claims after issue treated as first launch")
	}
}
