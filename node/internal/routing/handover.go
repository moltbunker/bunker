//go:build darwin || linux

package routing

import (
	"context"
	"crypto/sha256"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
)

// CanIssueHandover checks the time left for a new v2 issue and for D to
// serve. Callers must separately verify the selection and actual proofs.
// A retry of a prepared schedule uses its original issue time.
func CanIssueHandover(m [handoverCount]SelectionMember, issuedMS int64, skew time.Duration) bool {
	if skew < time.Millisecond || skew%time.Millisecond != 0 || skew > 24*time.Hour || issuedMS < 0 {
		return false
	}
	start := max(issuedMS, m[0].Slot.StartsMS, m[1].Slot.StartsMS, m[2].Slot.StartsMS)
	cut := m[0].Slot.EndsMS
	end := min(m[1].Slot.EndsMS, m[2].Slot.EndsMS, m[3].Slot.EndsMS)
	margin := 2 * skew.Milliseconds()
	return m[3].Slot.StartsMS == cut && cut > start && end > cut && cut-start > margin && end-cut > margin
}

// SelectHandover fixes four identities and listeners before any lease is
// requested. A and D share the first slot in disjoint half-open windows.
func SelectHandover(v release.Verified, deployment string, members [handoverCount]SelectionMember) ([32]byte, error) {
	if _, _, err := handoverWindow(v, deployment, members); err != nil {
		return [32]byte{}, err
	}
	return handoverSelectionDigest(v.Pin(), v.PlanDigest(), deployment, members)
}

// MatchesHandoverSelection checks a prior four-member commitment. As with
// MatchesSelection, authorization of the live release is a separate step.
func MatchesHandoverSelection(digest [32]byte, pin release.Pin, plan [32]byte, deployment string, members [handoverCount]SelectionMember) bool {
	_, _, err := storedHandoverWindow(digest, pin, plan, deployment, members)
	return err == nil
}

func handoverSelectionDigest(pin release.Pin, plan [32]byte, deployment string, members [handoverCount]SelectionMember) ([32]byte, error) {
	raw, err := records.Canonical(handoverSelection{
		Domain: "bunker/paper-selection", Version: 2, Network: pin.Network, Owner: pin.Owner,
		Agent: pin.Agent, Generation: pin.Generation, Release: pin.Digest, Plan: plan,
		Deployment: deployment, Members: members,
	})
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256(raw), nil
}

func handoverWindow(v release.Verified, deployment string, members [handoverCount]SelectionMember) (int64, int64, error) {
	start, _, err := placementWindow(v, deployment, [memberCount]SelectionMember(members[:memberCount]))
	if err != nil {
		return 0, 0, err
	}
	end, err := standbyEnd(v.Pin(), deployment, members, v.Limits(), v.Size(), v.Issued()*1000, v.Expires()*1000)
	return start, end, err
}

// The first three slots must already have a valid common window. D's
// interval then has to join A's exactly while both B and C continue.
func standbyEnd(pin release.Pin, deployment string, members [handoverCount]SelectionMember, limits manifest.Limits, size uint32, issued, expires int64) (int64, error) {
	d := members[3]
	end := min(members[1].Slot.EndsMS, members[2].Slot.EndsMS, d.Slot.EndsMS)
	if d.Slot.StartsMS != members[0].Slot.EndsMS || d.Slot.StartsMS >= end ||
		!validMember(pin, deployment, d, members[:memberCount], 1, limits, size, issued, expires) {
		return 0, ErrInvalid
	}
	return end, nil
}

func selectedHandoverMembers(members [handoverCount]Member) ([handoverCount]SelectionMember, error) {
	var selected [handoverCount]SelectionMember
	for i, m := range members {
		if m.Receipt == [32]byte{} {
			return [handoverCount]SelectionMember{}, ErrInvalid
		}
		for _, other := range members[:i] {
			if m.Receipt == other.Receipt {
				return [handoverCount]SelectionMember{}, ErrInvalid
			}
		}
		selected[i] = SelectionMember{Slot: m.Slot, Endpoint: m.Endpoint}
	}
	return selected, nil
}

func handoverProposal(v release.Verified, s Schedule) (handover, error) {
	pin := v.Pin()
	if s.Release != pin || s.Plan != v.PlanDigest() || len(s.Members) != handoverCount {
		return handover{}, ErrInvalid
	}
	members := [handoverCount]Member(s.Members)
	selected, err := selectedHandoverMembers(members)
	if err != nil {
		return handover{}, err
	}
	start, end, err := handoverWindow(v, s.Deployment, selected)
	cut := members[0].Slot.EndsMS
	if err != nil || s.IssuedMS < start || s.IssuedMS >= cut || s.ExpiresMS <= cut || s.ExpiresMS > end ||
		s.ExpiresMS-s.IssuedMS > int64(v.Placement().DurationSeconds)*1000 {
		return handover{}, ErrInvalid
	}
	return handover{
		Domain: "bunker/paper-activation", Version: 2, Network: pin.Network, Owner: pin.Owner,
		Agent: pin.Agent, Generation: pin.Generation, Release: pin.Digest, Plan: s.Plan, Deployment: s.Deployment,
		Members: members, IssuedMS: s.IssuedMS, ExpiresMS: s.ExpiresMS,
	}, nil
}

// RestoreHandoverProposal reconstructs a journaled v2 schedule. The full
// interval remains available for checking an existing approval after A
// expires. This cannot extend the launch or signing deadline.
func RestoreHandoverProposal(v release.Verified, expected [32]byte, raw []byte, now time.Time) (Schedule, error) {
	if len(raw) == 0 || len(raw) > MaxEnvelope-256 || expected == [32]byte{} || sha256.Sum256(raw) != expected || v.Valid(v.Pin(), now) != nil {
		return Schedule{}, ErrInvalid
	}
	a, err := records.DecodeUnsigned[handover](raw)
	if err != nil || !inWindow(now, a.IssuedMS, a.ExpiresMS) {
		return Schedule{}, ErrInvalid
	}
	return restoreHandover(v, a)
}

func restoreHandover(v release.Verified, a handover) (Schedule, error) {
	s := Schedule{Release: v.Pin(), Plan: a.Plan, Deployment: a.Deployment, Members: a.Members[:], IssuedMS: a.IssuedMS, ExpiresMS: a.ExpiresMS}
	reconstructed, err := handoverProposal(v, s)
	if err != nil || reconstructed != a {
		return Schedule{}, ErrInvalid
	}
	return s, nil
}

// RecoverWithSkew accepts either fixed or handover schedules. The local
// verifier must have an independent upper bound on its clock error. Zero
// means an exact clock. If confidence is lost, stop using the grant.
func RecoverWithSkew(ctx context.Context, v release.Verified, expected [32]byte, signed []byte, now time.Time, skew time.Duration) (Grant, error) {
	if err := ctx.Err(); err != nil {
		return Grant{}, err
	}
	pin := v.Pin()
	if skew < 0 || skew > 24*time.Hour || expected == [32]byte{} || len(signed) == 0 || len(signed) > MaxEnvelope || v.Valid(pin, now) != nil {
		return Grant{}, ErrInvalid
	}
	if g, err := Recover(ctx, v, expected, signed, now); err == nil {
		g.skew = skew
		if !g.ValidAt(now) {
			return Grant{}, ErrInvalid
		}
		return g, nil
	}
	if err := ctx.Err(); err != nil {
		return Grant{}, err
	}

	approval, err := records.OpenTyped[handoverApproval](signed, pin.Owner[:])
	if err != nil || approval.Domain != "bunker/paper-launch-approval" || approval.Version != 2 || approval.Digest != expected || approval.Evidence == [32]byte{} {
		return Grant{}, ErrInvalid
	}
	a := approval.Schedule
	if _, err := restoreHandover(v, a); err != nil {
		return Grant{}, ErrInvalid
	}
	raw, err := records.Canonical(a)
	if err != nil || len(raw) > MaxEnvelope-256 || sha256.Sum256(raw) != expected {
		return Grant{}, ErrInvalid
	}
	g := Grant{pin: pin, digest: expected, evidence: approval.Evidence, members: [memberCount]Member(a.Members[:memberCount]), standby: a.Members[3], skew: skew, issuedMS: a.IssuedMS, expiresMS: a.ExpiresMS}
	if !g.ValidAt(now) {
		return Grant{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Grant{}, err
	}
	return g, nil
}
