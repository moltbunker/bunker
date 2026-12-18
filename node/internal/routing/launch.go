//go:build darwin || linux

package routing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime/paper"
)

const referencePlan = "a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f"

// ReferenceProfile checks the signed plan and the complete reviewed tuple.
// Staging must still verify the bytes, release validity and local authority.
func ReferenceProfile(v release.Verified) bool { return referenceProfile(v) }

func referenceProfile(v release.Verified) bool {
	plan, chunks := v.PlanDigest(), v.Chunks()
	if v.Pin().Network != "research" || hex.EncodeToString(plan[:]) != referencePlan ||
		!paper.QualifiedComponent(v.Component(), v.Size()) || len(chunks) != 2 {
		return false
	}
	first, second := hex.EncodeToString(chunks[0][:]), hex.EncodeToString(chunks[1][:])
	switch v.Size() {
	case paper.ComponentBytes:
		return first == "8be9f5f16a0c1232495667e9983430b19cc3ea56b0b9172aa22f8f2ba8aac658" &&
			second == "9b698ee10303e93f249a2de63aff4e33a7e95c1ed8eedb4823c7989f80648a26"
	case paper.CompactBytes:
		return first == "0a84337ad315a706febc93ac9a1befab9c4d8b3ab6e40c00529d44b2343a8c03" &&
			second == "e3ed3462c9bf1cf1008854d65250c319812155835408a32de986e1d8fe1e7f5a"
	default:
		return false
	}
}

// ReviewLaunch accepts only local probe transcripts and the exact durable
// lease records. The independent authority repeats all wire checks itself.
func ReviewLaunch(ctx context.Context, v release.Verified, approval []byte, s Schedule, leases [memberCount]LeaseEvidence, claims [memberCount]Claims) (LaunchReview, error) {
	if err := ctx.Err(); err != nil {
		return LaunchReview{}, err
	}
	now := time.Now()
	if len(s.Members) != memberCount || v.Valid(s.Release, now) != nil || v.CheckApproval(approval) != nil ||
		!inWindow(now, s.IssuedMS, s.ExpiresMS) {
		return LaunchReview{}, ErrInvalid
	}
	s.Members = slices.Clone(s.Members)
	payload, err := Payload(v, s)
	if err != nil || len(payload) > MaxEnvelope-256 {
		return LaunchReview{}, ErrInvalid
	}
	packet := launchPacket{Domain: "bunker/paper-launch", Version: 1, Release: approval, Schedule: payload}
	review := LaunchReview{release: v, plan: s, digest: sha256.Sum256(payload), checkedMS: now.UnixMilli(), deadlineMS: s.ExpiresMS}
	if err := review.verifyInitial(ctx, now, leases, claims, &packet.Evidence); err != nil {
		return LaunchReview{}, err
	}
	review.packet, err = records.Canonical(packet)
	if err != nil || len(review.packet) > 32768 || !review.Fresh(time.Now()) {
		return LaunchReview{}, ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return LaunchReview{}, err
	}
	return review, nil
}

// Both launch profiles require fresh probes for the same three initial
// slots. A later replacement cannot satisfy any of those checks.
func (review *LaunchReview) verifyInitial(ctx context.Context, now time.Time, leases [memberCount]LeaseEvidence, claims [memberCount]Claims, evidence *[memberCount]launchMember) error {
	seen := make(map[[32]byte]bool, 5)
	ready := 0
	for i, m := range review.plan.Members[:memberCount] {
		if err := ctx.Err(); err != nil {
			return err
		}
		l := leases[i]
		ack, err := peer.VerifyLease(m.Slot, l.Proposal, l.Receipt, now)
		if err != nil || sha256.Sum256(l.Receipt) != m.Receipt || ack.AcceptedMS > review.plan.IssuedMS {
			return ErrInvalid
		}
		entry := launchMember{Proposal: l.Proposal, Receipt: l.Receipt, Ready: []byte{}, Retained: []byte{}}
		c := claims[i]
		status := CopyStatus{Provider: m.Slot.Provider}
		for kind, obs := range [...]Observation{c.Ready, c.Retained} {
			retained := kind == 1
			if len(obs.Signed) == 0 {
				if obs.Probe != (peer.Probe{}) || retained && i > 0 {
					return ErrInvalid
				}
				continue
			}
			p := obs.Probe
			if p.Slot != m.Slot || p.Receipt != m.Receipt || p.Endpoint != m.Endpoint ||
				p.IssuedMS < ack.AcceptedMS || seen[p.Challenge] {
				return ErrInvalid
			}
			seen[p.Challenge] = true

			if retained {
				if i == 0 || peer.VerifyRetentionFor(p, obs.Signed, review.release.Component(), review.release.Size(), now) != nil {
					return ErrInvalid
				}
				entry.Retained = obs.Signed
				status.RetainedUntilMS = m.Slot.EndsMS
			} else {
				if _, err := peer.VerifyReadiness(p, obs.Signed, now); err != nil {
					return ErrInvalid
				}
				entry.Ready = obs.Signed
				ready++
			}
			deadline := p.IssuedMS + min(m.Slot.EndsMS-p.IssuedMS, int64(15000))
			if retained {
				status.RetentionProofUntilMS = deadline
			} else {
				status.ReadyUntilMS = deadline
			}
			review.deadlineMS = min(review.deadlineMS, deadline)
		}
		evidence[i] = entry
		review.copies[i] = status
	}
	if ready < 2 {
		return ErrInvalid
	}
	return nil
}

func (r LaunchReview) Packet() []byte                  { return bytes.Clone(r.packet) }
func (r LaunchReview) Digest() [32]byte                { return r.digest }
func (r LaunchReview) Copies() [memberCount]CopyStatus { return r.copies }

// ValidUntilMS is the exclusive end of the schedule or its earliest proof.
func (r LaunchReview) ValidUntilMS() int64 { return r.deadlineMS }

func (r LaunchReview) Fresh(now time.Time) bool {
	return r.digest != [32]byte{} && inWindow(now, r.checkedMS, r.deadlineMS)
}

// Approval requires the independently selected digest, never one taken
// from the signed response. Recheck proof freshness when committing.
func (r LaunchReview) Approval(ctx context.Context, expected [32]byte, signed []byte) (Grant, error) {
	now := time.Now()
	if !r.Fresh(now) || expected != r.digest {
		return Grant{}, ErrInvalid
	}
	grant, err := Verify(ctx, r.release, r.plan, expected, signed, now)
	if err != nil {
		return Grant{}, err
	}
	if grant.evidence != sha256.Sum256(r.packet) {
		return Grant{}, ErrInvalid
	}
	return grant, nil
}

// Recover revalidates the signed schedule against a separate release and
// activation pin. This does not refresh health or reenable a worker.
func Recover(ctx context.Context, v release.Verified, expected [32]byte, signed []byte, now time.Time) (Grant, error) {
	if err := ctx.Err(); err != nil {
		return Grant{}, err
	}
	pin := v.Pin()
	if len(signed) > MaxEnvelope || v.Valid(pin, now) != nil {
		return Grant{}, ErrInvalid
	}
	approval, err := records.OpenTyped[launchApproval](signed, pin.Owner[:])
	if err != nil {
		return Grant{}, ErrInvalid
	}
	a := approval.Schedule
	return Verify(ctx, v, Schedule{Release: pin, Plan: a.Plan, Deployment: a.Deployment, Members: a.Members[:], IssuedMS: a.IssuedMS, ExpiresMS: a.ExpiresMS}, expected, signed, now)
}
func (r LaunchReview) PlanDigest() [32]byte { return r.plan.Plan }

// Proposal returns a private copy for the requester's durable outbox.
// The requester can recover its exact schedule after losing the owner reply.
func (r LaunchReview) Proposal() (Schedule, []byte, error) {
	if !r.Fresh(time.Now()) {
		return Schedule{}, nil, ErrInvalid
	}
	s := r.plan
	s.Members = slices.Clone(s.Members)
	raw, err := Payload(r.release, s)
	if err != nil || sha256.Sum256(raw) != r.digest {
		return Schedule{}, nil, ErrInvalid
	}
	return s, raw, nil
}

// RestoreProposal reconstructs a prior unsigned request. It cannot serve as
// a grant. A retry still requires new observations and the independent owner.
func RestoreProposal(v release.Verified, expected [32]byte, raw []byte, now time.Time) (Schedule, error) {
	if len(raw) == 0 || len(raw) > MaxEnvelope-256 || sha256.Sum256(raw) != expected || v.Valid(v.Pin(), now) != nil {
		return Schedule{}, ErrInvalid
	}
	a, err := records.DecodeUnsigned[activation](raw)
	if err != nil || !inWindow(now, a.IssuedMS, a.ExpiresMS) {
		return Schedule{}, ErrInvalid
	}
	s := Schedule{Release: v.Pin(), Plan: a.Plan, Deployment: a.Deployment, Members: a.Members[:], IssuedMS: a.IssuedMS, ExpiresMS: a.ExpiresMS}
	reconstructed, err := proposal(v, s)
	if err != nil || reconstructed != a {
		return Schedule{}, ErrInvalid
	}
	return s, nil
}
