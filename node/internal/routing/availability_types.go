//go:build darwin || linux

package routing

// The windows describe schedule time only. Neither eligibility nor an
// earlier observation confers serving, storage or writer authority.
type WindowState uint8

const (
	WindowEligible WindowState = iota + 1
	WindowCutoff
	WindowExpired
	WindowClockLost
	WindowBeforeStart
)

type Availability struct {
	Release, Activation                                       [32]byte
	EstimateMS                                                int64
	ObservedMS, IssuedMS, HandoverMS, ExpiresMS, ClockErrorMS int64
	Window                                                    WindowState
	Eligible                                                  uint32
	Reader                                                    *ReaderStatus
	Standby                                                   *StandbyStatus
}

// Masks use signed member order A, B, C, D from the least significant bit.
// D is ordinal four even though it takes over the first serving slot.
type ReaderStatus struct {
	Seeds, Quarantined, Deferred uint32
	Last                         *ReadObservation
}

type ReadOutcome uint8

const (
	ReadAnswered ReadOutcome = iota + 1
	ReadMissing
	ReadUnavailable
	ReadCanceled
	ReadDeadline
	ReadDenied
)

// Only a validated listing or application reply can set an ordinal.
// Ordinal zero means no such response. No request or response body is kept.
type ReadObservation struct {
	CompletedMS          int64
	Lookups, Queries     uint32
	Directory, Responder uint32
	Outcome              ReadOutcome
}

type StandbyStage uint8

const (
	StandbyFetching StandbyStage = iota + 1
	StandbyWaitingSources
	StandbyWaitingCapacity
	StandbyRetained
	StandbyPublished
	StandbyUnavailable
)

// VerifiedMS is a past local verification, not a remote attestation.
type StandbyStatus struct {
	Stage      StandbyStage
	VerifiedMS int64
	Sources    uint32
	Exhausted  bool
}
