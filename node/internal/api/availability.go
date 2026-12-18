package api

import (
	"context"

	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

// AvailabilitySource is local, read-only and scoped to one boot. It may
// check the local trust store but cannot contact providers on request.
type AvailabilitySource interface {
	Availability(context.Context) (routing.Availability, error)
}

func (a *auth) mayReadAvailability(role string) bool {
	return role == "cli" || role == "desktop" && a.desktopAvailability
}

func (c *control) GetAvailability(ctx context.Context, req *v1.AvailabilityRequest) (*v1.Availability, error) {
	// The interceptor authenticated this principal for this exact read.
	// Keep invocationCaller and every operation that contacts peers CLI-only.
	caller, _ := ctx.Value(callerKey{}).(string)
	role, _ := ctx.Value(roleKey{}).(string)
	if caller == "" || !c.auth.mayReadAvailability(role) {
		return nil, denied
	}
	if rpc.CheckRequest(req) != nil || req.Header.Profile != c.auth.profile {
		return nil, invalid
	}
	source := c.cfg.ReaderAvailability
	if req.GetStandby() {
		source = c.cfg.StandbyAvailability
	}
	if req.Generation != c.auth.generation || source == nil {
		return nil, unavailable
	}
	if err := c.snapshotAvailable(ctx); err != nil {
		return nil, err
	}
	// A local clock or storage check can block. Acquire no lifecycle lock
	// across it and discard the result if a drain or shutdown intervenes.
	observation, err := source.Availability(ctx)
	if stopped := c.snapshotAvailable(ctx); stopped != nil {
		return nil, stopped
	}
	if err != nil {
		return nil, unavailable
	}
	result := availabilityResult(req, observation)
	if err := rpc.CheckAvailability(req, result); err != nil {
		return nil, unavailable
	}
	return result, nil
}

func availabilityResult(req *v1.AvailabilityRequest, a routing.Availability) *v1.Availability {
	out := &v1.Availability{
		RequestId: req.Header.RequestId, Generation: req.Generation,
		ReleaseSha256: a.Release[:], ActivationSha256: a.Activation[:],
		IssuedMs: a.IssuedMS, ObservedMs: a.ObservedMS, EstimateMs: a.EstimateMS,
		HandoverMs: a.HandoverMS, ExpiresMs: a.ExpiresMS, ClockErrorMs: a.ClockErrorMS,
		CutoffMs: a.ExpiresMS - a.ClockErrorMS, Eligible: a.Eligible, Window: v1.Availability_Window(a.Window),
	}
	if r := a.Reader; r != nil {
		out.Reader = &v1.ReaderStatus{Seeds: r.Seeds, Quarantined: r.Quarantined, Deferred: r.Deferred}
		if last := r.Last; last != nil {
			out.Reader.Last = &v1.ReadObservation{
				CompletedMs: last.CompletedMS, Lookups: last.Lookups, Queries: last.Queries,
				Directory: last.Directory, Responder: last.Responder, Outcome: v1.ReadObservation_Outcome(last.Outcome),
			}
		}
	}
	if s := a.Standby; s != nil {
		out.Standby = &v1.StandbyStatus{Stage: v1.StandbyStatus_Stage(s.Stage), VerifiedMs: s.VerifiedMS, Sources: s.Sources, Exhausted: s.Exhausted}
	}
	return out
}
