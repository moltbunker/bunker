//go:build darwin || linux

package routing

import (
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/release"
)

// Observation binds a response to the request emitted by the local host.
// The entire zero value represents an absent claim.
type Observation struct {
	Probe  peer.Probe
	Signed []byte
}

type Claims struct {
	Ready, Retained Observation
}

type LeaseEvidence struct {
	Proposal, Receipt []byte
}

// CopyStatus records signed assertions. No member receives writer authority
// in the stateless public profile. Zero deadlines mean no such claim.
type CopyStatus struct {
	Provider                                             [32]byte
	ReadyUntilMS, RetentionProofUntilMS, RetainedUntilMS int64
}

type LaunchReview struct {
	release               release.Verified
	plan                  Schedule
	digest                [32]byte
	packet                []byte
	checkedMS, deadlineMS int64
	copies                [memberCount]CopyStatus
}

// The signed evidence can change on an exact retry. The pinned schedule
// and its lifetime cannot change.
type launchApproval = approvalWire[activation]
type handoverApproval = approvalWire[handover]

type approvalWire[T activation | handover] struct {
	Domain   string   `cbor:"1,keyasint"`
	Version  uint64   `cbor:"2,keyasint"`
	Schedule T        `cbor:"3,keyasint"`
	Digest   [32]byte `cbor:"4,keyasint"`
	Evidence [32]byte `cbor:"5,keyasint"`
}

type launchMember struct {
	Proposal []byte `cbor:"1,keyasint"`
	Receipt  []byte `cbor:"2,keyasint"`
	Ready    []byte `cbor:"3,keyasint"`
	Retained []byte `cbor:"4,keyasint"`
}

type launchPacket = packetWire[[memberCount]launchMember]
type handoverPacket = packetWire[[handoverCount]launchMember]

type packetWire[T [memberCount]launchMember | [handoverCount]launchMember] struct {
	Domain   string `cbor:"1,keyasint"`
	Version  uint64 `cbor:"2,keyasint"`
	Release  []byte `cbor:"3,keyasint"`
	Schedule []byte `cbor:"4,keyasint"`
	Evidence T      `cbor:"5,keyasint"`
}

// LaunchSummary describes authenticated claims in one packet. The deadline
// is exclusive. RecoveryOnly requires an existing owner journal decision.
// This carries no authority to activate a schedule or serve a caller.
type LaunchSummary struct {
	Ready, Retained uint32
	ValidUntilMS    int64
	RecoveryOnly    bool
}
