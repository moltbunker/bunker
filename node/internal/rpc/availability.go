package rpc

import (
	"bytes"
	"time"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/scheduler"
)

const lastAvailabilityMS = 253402300799999

// CheckAvailability binds a validated local observation to the exact boot,
// request and enrolled role. It does not turn a report into a route grant.
func CheckAvailability(req *v1.AvailabilityRequest, reply *v1.Availability) error {
	if CheckRequest(req) != nil || checkControl(reply) != nil ||
		req.Generation != reply.Generation || req.Header.RequestId != reply.RequestId ||
		req.Standby != (reply.Standby != nil) {
		return ErrControl
	}
	return nil
}

func checkAvailabilityResult(a *v1.Availability) error {
	if a.Generation == 0 || len(a.RequestId) > 128 || !identifier.MatchString(a.RequestId) ||
		!validCommitment(a.ReleaseSha256) || !validCommitment(a.ActivationSha256) ||
		bytes.Equal(a.ReleaseSha256, a.ActivationSha256) || (a.Reader == nil) == (a.Standby == nil) ||
		!validWindow(a) {
		return ErrControl
	}
	if a.Reader != nil {
		if !validReader(a) {
			return ErrControl
		}
	} else if !validStandby(a) {
		return ErrControl
	}
	return nil
}

// Reconstruct the expected result from both readings. The three original
// leases cover the whole grant except A, whose slot passes to D at H.
// This is an as-of snapshot. The caller must never route from these bits.
func validWindow(a *v1.Availability) bool {
	e, start, h, end := a.ClockErrorMs, a.IssuedMs, a.HandoverMs, a.ExpiresMs
	if start <= 0 || start >= end || end > lastAvailabilityMS || e < 0 || e > (24*time.Hour).Milliseconds() ||
		a.CutoffMs != end-e || end-start <= 2*e || (e == 0) != (h == 0) ||
		h != 0 && (h <= start || h >= end) {
		return false
	}
	if a.Window == v1.Availability_WINDOW_CLOCK_LOST {
		return a.ObservedMs == 0 && a.EstimateMs == 0 && a.Eligible == 0
	}
	lo, hi := min(a.ObservedMs, a.EstimateMs), max(a.ObservedMs, a.EstimateMs)
	if lo <= 0 || hi > lastAvailabilityMS || hi-lo > min(e, scheduler.WakeThreshold.Milliseconds()) {
		return false
	}
	var eligible uint32
	var window v1.Availability_Window
	switch {
	case lo-e >= end:
		window = v1.Availability_WINDOW_EXPIRED
	case hi+e >= end:
		window = v1.Availability_WINDOW_CUTOFF
	case lo-e < start:
		window = v1.Availability_WINDOW_BEFORE_START
	default:
		window = v1.Availability_WINDOW_ELIGIBLE
		eligible = 6 // B and C cover both intervals
		if h == 0 || hi+e < h {
			eligible |= 1
		}
		if h != 0 && lo-e >= h {
			eligible |= 8
		}
	}
	return a.Window == window && a.Eligible == eligible
}

func validReader(a *v1.Availability) bool {
	allowed := uint32(7)
	if a.HandoverMs != 0 {
		allowed = 15
	}
	seeds := a.Reader.Seeds
	if seeds == 0 || seeds & ^allowed != 0 || a.Reader.Quarantined & ^allowed != 0 ||
		a.Reader.Deferred & ^seeds != 0 || a.Reader.Quarantined&a.Reader.Deferred != 0 {
		return false
	}
	r := a.Reader.Last
	if r == nil {
		return true
	}
	if r.CompletedMs < 0 || r.CompletedMs > lastAvailabilityMS || a.ObservedMs != 0 && r.CompletedMs > a.ObservedMs ||
		r.CompletedMs == 0 && a.Window != v1.Availability_WINDOW_CLOCK_LOST ||
		r.CompletedMs > 0 && (r.Lookups|r.Queries)&8 != 0 && r.CompletedMs-a.ClockErrorMs < a.HandoverMs ||
		(r.Lookups|r.Queries) & ^seeds != 0 || r.Directory > 4 || r.Responder > 4 ||
		r.Directory != 0 && r.Lookups&(1<<(r.Directory-1)) == 0 ||
		r.Directory == 0 && r.Queries != 0 || r.Responder != 0 && r.Queries&(1<<(r.Responder-1)) == 0 {
		return false
	}
	switch r.Outcome {
	case v1.ReadObservation_OUTCOME_ANSWERED, v1.ReadObservation_OUTCOME_MISSING:
		// Check the historical response at completion. A later snapshot
		// can legitimately have different eligible members or a lost clock.
		lo, hi := r.CompletedMs-a.ClockErrorMs, r.CompletedMs+a.ClockErrorMs
		return r.Responder != 0 && lo >= a.IssuedMs && hi < a.ExpiresMs &&
			(r.Responder != 1 || a.HandoverMs == 0 || hi < a.HandoverMs) &&
			(r.Responder != 4 || lo >= a.HandoverMs)
	case v1.ReadObservation_OUTCOME_CANCELED, v1.ReadObservation_OUTCOME_DEADLINE,
		v1.ReadObservation_OUTCOME_UNAVAILABLE, v1.ReadObservation_OUTCOME_DENIED:
		return r.Responder == 0
	}
	return false
}

func validStandby(a *v1.Availability) bool {
	s := a.Standby
	if a.HandoverMs == 0 || a.ExpiresMs-a.HandoverMs <= 2*a.ClockErrorMs || s.Sources & ^uint32(6) != 0 ||
		s.VerifiedMs < 0 || s.VerifiedMs > lastAvailabilityMS || a.ObservedMs != 0 && s.VerifiedMs > a.ObservedMs ||
		s.VerifiedMs > 0 && (s.VerifiedMs-a.ClockErrorMs < a.IssuedMs || s.VerifiedMs >= a.CutoffMs) ||
		s.Exhausted && (s.Sources == 0 || s.VerifiedMs != 0) ||
		s.Stage != v1.StandbyStatus_STAGE_UNAVAILABLE && a.Window != v1.Availability_WINDOW_ELIGIBLE {
		return false
	}
	switch s.Stage {
	case v1.StandbyStatus_STAGE_FETCHING:
		return s.VerifiedMs == 0 && !s.Exhausted
	case v1.StandbyStatus_STAGE_WAITING_SOURCES:
		return s.Exhausted
	case v1.StandbyStatus_STAGE_WAITING_CAPACITY:
		return !s.Exhausted
	case v1.StandbyStatus_STAGE_RETAINED:
		return s.VerifiedMs > 0
	case v1.StandbyStatus_STAGE_PUBLISHED:
		return s.VerifiedMs-a.ClockErrorMs >= a.HandoverMs && a.Eligible&8 != 0
	case v1.StandbyStatus_STAGE_UNAVAILABLE:
		return true
	}
	return false
}
