package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider/leases"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/scheduler"
)

func (s *resumedProvider) Chunk(ctx context.Context, key []byte, digest [32]byte, index uint32) ([]byte, error) {
	if !s.published.Load() || !s.enter() {
		return nil, leases.ErrDenied
	}
	defer s.leave()
	return s.Serving.Chunk(ctx, key, digest, index)
}

func (s *resumedProvider) standbyValid(g routing.Grant) bool {
	return s.life.Err() == nil && s.ad.Occupied() && standbyEligible(s.manager, s.capacity, g, s.anchor)
}

func standbyEligible(manager *leases.Manager, capacity *scheduler.Scheduler, g routing.Grant, anchor time.Time) bool {
	now := time.Now()
	estimate, ok := manager.EstimateClock(anchor, now, g.Uncertainty())
	return standbyHealthy(capacity) && ok && g.ValidAt(now) && g.ValidAt(estimate)
}

func standbyHealthy(capacity *scheduler.Scheduler) bool {
	health := capacity.ActiveHealth()
	return health.Fresh && !health.Sleeping && !capacity.Stats().Draining
}

// This one local task owns the transfer and the timer. Closing the profile
// cancels and joins it before releasing any storage. Neither the status
// socket nor an inbound stream can create a second activation.
func (s *resumedProvider) startStandby(r *resumeInput, h *p2p.Host, log *slog.Logger) {
	if !s.enter() {
		return
	}
	go func() {
		defer s.leave()
		ctx := s.life
		if err := s.runStandby(r, h, log); err != nil {
			s.recovery.unavailable(err)
			if ctx.Err() == nil {
				log.WarnContext(ctx, "standby_unavailable")
			}
			return
		}
		s.published.Store(true)
		log.InfoContext(ctx, "standby_serving")
	}()
}

// Retry only exhausted source lists and temporary scheduler refusals.
// A retry always checks fresh power/sleep observations and the original
// clock anchor. A successful stage is never run twice.
func (s *resumedProvider) runStandby(r *resumeInput, h *p2p.Host, log *slog.Logger) error {
	ctx := s.life
	valid := func() bool { return s.standbyValid(r.grant) }
	if len(r.sources) > 0 {
		if err := s.recovery.retry(ctx, valid, log, func() error {
			return s.transfer.PrefetchStandby(ctx, h, r.grant, r.sources)
		}); err != nil {
			return err
		}
		if !s.recovery.verified(s.anchor) {
			return errResumeProvider
		}
	}
	if !valid() {
		return errResumeProvider
	}
	log.InfoContext(ctx, "standby_retained")
	if err := s.recovery.retry(ctx, valid, log, func() error {
		return s.AwaitStandbySince(ctx, s.transfer, r.grant, h, s.anchor)
	}); err != nil {
		return err
	}
	// startCached has now independently verified the component again.
	if !s.recovery.verified(s.anchor) {
		return errResumeProvider
	}
	return s.recovery.retry(ctx, valid, log, func() error { return s.PublishListing(ctx, r.listing) })
}

// PrefetchStandby joins the source marker with ErrDenied and each
// failed exchange. Permit a peer's own timeout or bad chunk, but never
// let the marker hide a local failure or cancellation.
func standbySourceFailure(err error) bool {
	switch err {
	case leases.ErrStandbySources, leases.ErrDenied, p2p.ErrDenied, p2p.ErrBusy, p2p.ErrProbe, release.ErrInvalid, context.DeadlineExceeded:
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, cause := range joined.Unwrap() {
			if !standbySourceFailure(cause) {
				return false
			}
		}
		return true
	}
	cause := errors.Unwrap(err)
	return cause != nil && standbySourceFailure(cause)
}

func standbyRetry(err error) (routing.StandbyStage, bool) {
	switch {
	case errors.Is(err, leases.ErrStandbySources) && standbySourceFailure(err):
		if errors.Is(err, p2p.ErrBusy) {
			return routing.StandbyWaitingCapacity, true
		}
		return routing.StandbyWaitingSources, true
	case err == scheduler.ErrCapacity || err == scheduler.ErrPaused || err == p2p.ErrBusy:
		return routing.StandbyWaitingCapacity, true
	default:
		return 0, false
	}
}

func retryStandby(ctx context.Context, valid func() bool, log *slog.Logger, step func() error) error {
	delay := 250 * time.Millisecond
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !valid() {
			return errResumeProvider
		}
		err := step()
		if stopped := ctx.Err(); stopped != nil {
			return stopped
		}
		stage, ok := standbyRetry(err)
		if err != nil && !ok {
			return err
		}
		// A batch can report ErrPaused for a stale sample or a drain.
		// Recheck after the operation as well as after each backoff.
		if !valid() {
			return errResumeProvider
		}
		if err == nil {
			return nil
		}
		if attempt == 2 {
			if stage == routing.StandbyWaitingCapacity {
				log.WarnContext(ctx, "standby_waiting_for_capacity")
			} else {
				log.WarnContext(ctx, "standby_waiting_for_component")
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(8*time.Second, 2*delay)
	}
}
