//go:build darwin || linux

package routing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
)

// MatchesSelectedHandover authenticates a committed activation against all
// four durable reservations. A's lease may already have ended. Its original
// receipt and the full signed schedule must still match.
func MatchesSelectedHandover(pin release.Pin, plan [32]byte, deployment string, members [handoverCount]SelectionMember, receipts [handoverCount][32]byte, digest [32]byte, signed []byte, now time.Time) bool {
	selection, err := handoverSelectionDigest(pin, plan, deployment, members)
	if err != nil {
		return false
	}
	a, err := checkedHandoverApproval(signed, deployment, selection, digest, now)
	if err != nil {
		return false
	}
	for i, m := range a.Members {
		if m.Receipt != receipts[i] || m.Slot != members[i].Slot || m.Endpoint != members[i].Endpoint {
			return false
		}
	}
	return true
}

// CheckHandoverApproval checks an existing signature throughout its active
// interval. It cannot authorize issuance, install a pin or establish that a
// provider's lease is currently eligible.
func CheckHandoverApproval(approval []byte, deployment string, selection, digest [32]byte, now time.Time) error {
	_, err := checkedHandoverApproval(approval, deployment, selection, digest, now)
	return err
}

func checkedHandoverApproval(approval []byte, deployment string, selection, digest [32]byte, now time.Time) (handover, error) {
	if len(approval) == 0 || len(approval) > MaxEnvelope {
		return handover{}, ErrInvalid
	}
	// The embedded key is untrusted until both independent commitments match.
	envelope, err := records.DecodeUnsigned[[4]any](approval)
	payload, ok := envelope[2].([]byte)
	if err != nil || !ok {
		return handover{}, ErrInvalid
	}
	candidate, err := records.DecodeUnsigned[handoverApproval](payload)
	if err != nil || candidate.Domain != "bunker/paper-launch-approval" || candidate.Version != 2 ||
		candidate.Digest != digest || candidate.Evidence == [32]byte{} {
		return handover{}, ErrInvalid
	}
	pin, err := pinnedHandover(candidate.Schedule, deployment, selection, digest, now)
	if err != nil {
		return handover{}, err
	}
	signed, err := records.OpenTyped[handoverApproval](approval, pin.Owner[:])
	if err != nil || signed != candidate {
		return handover{}, ErrInvalid
	}
	return signed.Schedule, nil
}

func pinnedHandover(a handover, deployment string, selection, digest [32]byte, now time.Time) (release.Pin, error) {
	if digest == [32]byte{} || a.Domain != "bunker/paper-activation" || a.Version != 2 ||
		a.Deployment != deployment || !inWindow(now, a.IssuedMS, a.ExpiresMS) {
		return release.Pin{}, ErrInvalid
	}
	raw, err := records.Canonical(a)
	if err != nil || len(raw) > MaxEnvelope-256 || sha256.Sum256(raw) != digest {
		return release.Pin{}, ErrInvalid
	}
	pin := release.Pin{Network: a.Network, Owner: a.Owner, Agent: a.Agent, Generation: a.Generation, Digest: a.Release}
	selected, err := selectedHandoverMembers(a.Members)
	if err != nil {
		return release.Pin{}, ErrInvalid
	}
	start, end, err := storedHandoverWindow(selection, pin, a.Plan, deployment, selected)
	cut := selected[0].Slot.EndsMS
	if err != nil || a.IssuedMS < start || a.IssuedMS >= cut || a.ExpiresMS <= cut || a.ExpiresMS > end {
		return release.Pin{}, ErrInvalid
	}
	return pin, nil
}

// A selection or standalone approval has no release body. As in v1, all
// slots must fit one possible release with second-aligned endpoints. A
// starts before D, so the earliest lease is always one of A, B and C.
func storedHandoverWindow(selection [32]byte, pin release.Pin, plan [32]byte, deployment string, selected [handoverCount]SelectionMember) (int64, int64, error) {
	if selection == [32]byte{} || pin.Network != "research" || hex.EncodeToString(plan[:]) != referencePlan || !records.ValidIssuer(pin.Owner[:]) {
		return 0, 0, ErrInvalid
	}
	p := inspectionPlan()
	initial := [memberCount]SelectionMember(selected[:memberCount])
	last := inspectionExpiry(initial, int64(p.Placement.DurationSeconds))
	start, _, err := memberWindow(pin, deployment, initial, p.Service.Limits, peer.RetentionComponentSize, 1000, last)
	if err != nil {
		return 0, 0, ErrInvalid
	}
	end, err := standbyEnd(pin, deployment, selected, p.Service.Limits, peer.RetentionComponentSize, 1000, last)
	if err != nil {
		return 0, 0, ErrInvalid
	}
	computed, err := handoverSelectionDigest(pin, plan, deployment, selected)
	if err != nil || computed != selection {
		return 0, 0, ErrInvalid
	}
	return start, end, nil
}

// InspectHandoverPacket checks the four signed reservations and the first
// three members' launch evidence. No new owner reply may be requested at
// or after the handover, even for an otherwise live activation.
func InspectHandoverPacket(packet []byte, deployment string, selection, digest [32]byte, now time.Time) (LaunchSummary, error) {
	if len(packet) == 0 || len(packet) > 32768 {
		return LaunchSummary{}, ErrInvalid
	}
	p, err := records.DecodeUnsigned[handoverPacket](packet)
	if err != nil || p.Domain != "bunker/paper-launch" || p.Version != 2 || len(p.Schedule) > MaxEnvelope-256 {
		return LaunchSummary{}, ErrInvalid
	}
	a, err := records.DecodeUnsigned[handover](p.Schedule)
	if err != nil || !inWindow(now, a.IssuedMS, a.Members[0].Slot.EndsMS) {
		return LaunchSummary{}, ErrInvalid
	}
	pin, err := pinnedHandover(a, deployment, selection, digest, now)
	if err != nil {
		return LaunchSummary{}, ErrInvalid
	}
	v, err := release.Verify(context.Background(), inspectionPlan(), pin, p.Release, now)
	if err != nil {
		return LaunchSummary{}, ErrInvalid
	}
	if _, err := restoreHandover(v, a); err != nil {
		return LaunchSummary{}, ErrInvalid
	}
	d, evidence := a.Members[3], p.Evidence[3]
	if evidence.Ready == nil || evidence.Retained == nil || len(evidence.Ready) != 0 || len(evidence.Retained) != 0 ||
		sha256.Sum256(evidence.Receipt) != d.Receipt {
		return LaunchSummary{}, ErrInvalid
	}
	ack, err := peer.VerifyLease(d.Slot, evidence.Proposal, evidence.Receipt, now)
	if err != nil || ack.AcceptedMS > a.IssuedMS {
		return LaunchSummary{}, ErrInvalid
	}
	return inspectInitial(v, [memberCount]Member(a.Members[:memberCount]), [memberCount]launchMember(p.Evidence[:memberCount]), a.IssuedMS, a.Members[0].Slot.EndsMS, now)
}
