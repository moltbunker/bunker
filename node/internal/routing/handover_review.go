//go:build darwin || linux

package routing

import (
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
)

// HandoverReview cannot be committed through the fixed-placement journal.
// Its three copy statuses refer to the initial workers only.
type HandoverReview struct{ initial LaunchReview }

func (r HandoverReview) Digest() [32]byte                { return r.initial.Digest() }
func (r HandoverReview) Packet() []byte                  { return r.initial.Packet() }
func (r HandoverReview) Copies() [memberCount]CopyStatus { return r.initial.Copies() }
func (r HandoverReview) ValidUntilMS() int64             { return r.initial.ValidUntilMS() }
func (r HandoverReview) PlanDigest() [32]byte            { return r.initial.PlanDigest() }
func (r HandoverReview) Fresh(now time.Time) bool        { return r.initial.Fresh(now) }

// Proposal returns private copies for the durable request. An expired
// review cannot create a new request even if the activation would be live.
func (r HandoverReview) Proposal() (Schedule, []byte, error) {
	if !r.Fresh(time.Now()) {
		return Schedule{}, nil, ErrInvalid
	}
	s := r.initial.plan
	s.Members = slices.Clone(s.Members)
	a, err := handoverProposal(r.initial.release, s)
	if err != nil {
		return Schedule{}, nil, err
	}
	raw, err := records.Canonical(a)
	if err != nil || len(raw) > MaxEnvelope-256 || sha256.Sum256(raw) != r.Digest() || !r.Fresh(time.Now()) {
		return Schedule{}, nil, ErrInvalid
	}
	return s, raw, nil
}

func ReviewHandover(ctx context.Context, v release.Verified, approval []byte, s Schedule, leases [handoverCount]LeaseEvidence, claims [memberCount]Claims) (HandoverReview, error) {
	if err := ctx.Err(); err != nil {
		return HandoverReview{}, err
	}
	now := time.Now()
	if len(s.Members) != handoverCount || v.Valid(s.Release, now) != nil || v.CheckApproval(approval) != nil || !inWindow(now, s.IssuedMS, s.Members[0].Slot.EndsMS) {
		return HandoverReview{}, ErrInvalid
	}
	s.Members = slices.Clone(s.Members)
	proposal, err := handoverProposal(v, s)
	if err != nil {
		return HandoverReview{}, err
	}
	payload, err := records.Canonical(proposal)
	if err != nil || len(payload) > MaxEnvelope-256 {
		return HandoverReview{}, ErrInvalid
	}
	review := LaunchReview{release: v, plan: s, digest: sha256.Sum256(payload), checkedMS: now.UnixMilli(), deadlineMS: s.Members[0].Slot.EndsMS}
	var initial [memberCount]launchMember
	if err := review.verifyInitial(ctx, now, [memberCount]LeaseEvidence(leases[:memberCount]), claims, &initial); err != nil {
		return HandoverReview{}, err
	}
	d, l := s.Members[3], leases[3]
	ack, err := peer.VerifyLease(d.Slot, l.Proposal, l.Receipt, now)
	if err != nil || ack.AcceptedMS > s.IssuedMS || sha256.Sum256(l.Receipt) != d.Receipt {
		return HandoverReview{}, ErrInvalid
	}
	packet := handoverPacket{Domain: "bunker/paper-launch", Version: 2, Release: approval, Schedule: payload}
	copy(packet.Evidence[:], initial[:])
	packet.Evidence[3] = launchMember{Proposal: l.Proposal, Receipt: l.Receipt, Ready: []byte{}, Retained: []byte{}}
	review.packet, err = records.Canonical(packet)
	if err != nil || len(review.packet) > 32768 || !review.Fresh(time.Now()) {
		return HandoverReview{}, ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return HandoverReview{}, err
	}
	return HandoverReview{initial: review}, nil
}

func (r HandoverReview) Approval(ctx context.Context, expected [32]byte, signed []byte, skew time.Duration) (Grant, error) {
	now := time.Now()
	if !r.initial.Fresh(now) || expected != r.Digest() {
		return Grant{}, ErrInvalid
	}
	g, err := RecoverWithSkew(ctx, r.initial.release, expected, signed, now, skew)
	if err != nil {
		return Grant{}, err
	}
	if g.standby == (Member{}) || g.evidence != sha256.Sum256(r.initial.packet) || !r.initial.Fresh(time.Now().Add(skew)) {
		return Grant{}, ErrInvalid
	}
	return g, nil
}
