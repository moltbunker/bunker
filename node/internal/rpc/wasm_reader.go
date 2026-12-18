package rpc

import (
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

const MaxReaderMeeting = 2048

// A release selects all destinations. The caller only supplies public
// approvals, independent pins and explicit consent for a bounded operation.
func CheckWasmReaderRequest(q *v1.WasmReaderRequest) error {
	if q == nil || !validControlProof(q.Header) || !q.Public ||
		!validCommitment(q.Owner) || !validCommitment(q.Release) ||
		len(q.SignedRelease) == 0 || len(q.SignedRelease) > wasmapp.MaxReleaseBytes ||
		len(q.MeetingPoints) > MaxReaderMeeting ||
		(len(q.MeetingIssuer) > 0 || len(q.MeetingPoints) > 0) && (!q.Network || !validCommitment(q.MeetingIssuer)) {
		return ErrControl
	}
	switch q.Action {
	case "prepare":
		if q.Slot != 0 || q.Route != "" || len(q.Input) != 0 || len(q.Activation) != 0 || len(q.SignedActivation) != 0 {
			return ErrControl
		}
	case "query":
		if q.Slot > agentCloneCount || !agentRoute.MatchString(q.Route) || len(q.Input) > maxAgentInput ||
			!validCommitment(q.Activation) || len(q.SignedActivation) == 0 || len(q.SignedActivation) > wasmapp.MaxActivationBytes {
			return ErrControl
		}
	default:
		return ErrControl
	}
	return nil
}

func CheckWasmReaderReply(r *v1.WasmReaderReply) error {
	if r == nil || r.Generation == 0 || len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) ||
		!validCommitment(r.RequestSha256) || !validCommitment(r.Release) || !validCommitment(r.Activation) {
		return ErrControl
	}
	if len(r.Evidence) > 0 {
		if len(r.Evidence) > wasmapp.MaxEvidenceBytes || r.Slot != 0 || len(r.Provider) != 0 || len(r.Reply) != 0 {
			return ErrControl
		}
	} else if r.Slot == 0 || r.Slot > agentCloneCount || !validCommitment(r.Provider) || len(r.Reply) > wasmapp.MaxReply {
		return ErrControl
	}
	return nil
}
