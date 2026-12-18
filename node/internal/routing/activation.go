//go:build darwin || linux

package routing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
)

func proposal(v release.Verified, s Schedule) (activation, error) {
	pin := v.Pin()
	if s.Release != pin || s.Plan != v.PlanDigest() || len(s.Members) != memberCount {
		return activation{}, ErrInvalid
	}

	// Copy once. The bytes checked, authenticated and retained in Grant must
	// refer to the same snapshot, independent of later edits to the proposal.
	members := [memberCount]Member(s.Members)
	selected, err := selectedMembers(members)
	if err != nil {
		return activation{}, err
	}
	start, end, err := placementWindow(v, s.Deployment, selected)
	if err != nil || s.IssuedMS < start || s.ExpiresMS > end || s.IssuedMS >= s.ExpiresMS ||
		s.ExpiresMS-s.IssuedMS > int64(v.Placement().DurationSeconds)*1000 {
		return activation{}, ErrInvalid
	}
	return activation{
		Domain: "bunker/paper-activation", Version: 1, Network: pin.Network, Owner: pin.Owner,
		Agent: pin.Agent, Generation: pin.Generation, Release: pin.Digest, Plan: s.Plan,
		Deployment: s.Deployment, Members: members, IssuedMS: s.IssuedMS, ExpiresMS: s.ExpiresMS,
	}, nil
}

func selectedMembers(members [memberCount]Member) ([memberCount]SelectionMember, error) {
	var selected [memberCount]SelectionMember
	for i, m := range members {
		if m.Receipt == [32]byte{} {
			return [memberCount]SelectionMember{}, ErrInvalid
		}
		for _, other := range members[:i] {
			if m.Receipt == other.Receipt {
				return [memberCount]SelectionMember{}, ErrInvalid
			}
		}
		selected[i] = SelectionMember{Slot: m.Slot, Endpoint: m.Endpoint}
	}
	return selected, nil
}

// Payload encodes an unsigned proposal. Its digest and contents alone give
// no permission to serve. The caller must independently verify launch gates.
func Payload(v release.Verified, s Schedule) ([]byte, error) {
	a, err := proposal(v, s)
	if err != nil {
		return nil, err
	}
	return records.Canonical(a)
}

func inWindow(now time.Time, start, end int64) bool {
	// Compare instants rather than converting an out-of-range clock to int64.
	return !now.Before(time.UnixMilli(start)) && now.Before(time.UnixMilli(end))
}

// Verify authenticates the exact schedule under the verified release owner.
// expected is SHA-256 of a separately trusted canonical proposal. Never
// derive this pin from the presented envelope or a discovered route.
func Verify(ctx context.Context, v release.Verified, s Schedule, expected [32]byte, envelope []byte, now time.Time) (Grant, error) {
	if err := ctx.Err(); err != nil {
		return Grant{}, err
	}
	if expected == [32]byte{} || len(envelope) == 0 || len(envelope) > MaxEnvelope ||
		!inWindow(now, s.IssuedMS, s.ExpiresMS) || v.Valid(s.Release, now) != nil {
		return Grant{}, ErrInvalid
	}
	a, err := proposal(v, s)
	if err != nil {
		return Grant{}, err
	}
	raw, err := records.Canonical(a)
	if err != nil || len(raw) > MaxEnvelope-256 || sha256.Sum256(raw) != expected {
		return Grant{}, ErrInvalid
	}
	approval, err := records.OpenTyped[launchApproval](envelope, a.Owner[:])
	if err != nil || approval.Domain != "bunker/paper-launch-approval" || approval.Version != 1 || approval.Schedule != a ||
		approval.Digest != expected || approval.Evidence == [32]byte{} {
		return Grant{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return Grant{}, err
	}
	return Grant{pin: s.Release, digest: expected, evidence: approval.Evidence, members: a.Members, issuedMS: a.IssuedMS, expiresMS: a.ExpiresMS}, nil
}

func (g Grant) Digest() [32]byte     { return g.digest }
func (g Grant) Release() release.Pin { return g.pin }
func (g Grant) IssuedMS() int64      { return g.issuedMS }
func (g Grant) ExpiresMS() int64     { return g.expiresMS }

func (g Grant) Members() []Member {
	if g.digest == [32]byte{} {
		return nil
	}
	if g.standby != (Member{}) {
		return append(g.members[:], g.standby)
	}
	return g.members[:]
}

// Uncertainty is the caller's independent clock error bound. No network
// timestamp can establish that a local clock is within this bound.
func (g Grant) Uncertainty() time.Duration { return g.skew }

func (g Grant) covers(now time.Time, start, end int64) bool {
	return !now.Add(-g.skew).Before(time.UnixMilli(start)) && now.Add(g.skew).Before(time.UnixMilli(end))
}

// ValidAt checks the whole possible clock interval against the schedule.
// Call Check as well before contacting or serving from any particular member.
func (g Grant) ValidAt(now time.Time) bool {
	return g.digest != [32]byte{} && g.covers(now, g.issuedMS, g.expiresMS)
}

func (g Grant) Check(member Member, now time.Time) error {
	if !g.ValidAt(now) || !g.covers(now, member.Slot.StartsMS, member.Slot.EndsMS) ||
		(member != g.standby && !slices.Contains(g.members[:], member)) {
		return ErrInvalid
	}
	return nil
}

// CheckPrefetch permits only the two full-window replicas to supply bytes
// to the exact standby. It never grants a right to serve or advertise.
func (g Grant) CheckPrefetch(source, target Member, now time.Time) error {
	if g.standby == (Member{}) || target != g.standby || (source != g.members[1] && source != g.members[2]) {
		return ErrInvalid
	}
	return g.Check(source, now)
}

// Resolve accepts only the literal name or its exact release pin. Both
// require a live grant. Never normalize, percent-decode or follow redirects.
func Resolve(uri string, g Grant, now time.Time) (release.Pin, error) {
	if !g.ValidAt(now) {
		return release.Pin{}, ErrInvalid
	}
	name := "bunker://" + hex.EncodeToString(g.pin.Agent[:]) + "/paper-index"
	if uri != name && uri != name+"@"+hex.EncodeToString(g.pin.Digest[:]) {
		return release.Pin{}, ErrInvalid
	}
	return g.pin, nil
}
