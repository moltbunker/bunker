//go:build darwin || linux

package appclient

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime/paper"
)

// Use signed member order even when discovery promotes a seed or dispatch
// postpones D. The two providers for slot one need distinct observations.
func memberOrdinal(g routing.Grant, m routing.Member) uint32 {
	return uint32(1 + slices.Index(g.Members(), m))
}

// Check the prior completion before either returning or replacing it.
// The caller holds r.mu across the sample and the status operation.
func (r *Reader) sampleLocked() (clockReading, bool) {
	var completedMS int64
	if r.status.Last != nil {
		completedMS = r.status.Last.CompletedMS
	}
	return r.guard.sample(r.grant, completedMS)
}

// Complete a read once, before releasing the admission slot. Only the final
// local checks and timestamp are serialized. A canceled or stale reply must
// neither reach the caller nor appear as a successful application response.
func (r *Reader) complete(ctx context.Context, read routing.ReadObservation, err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	sample, ok := r.sampleLocked()
	now := sample.wall
	if !ok {
		// Record a failed operation without using this time for eligibility.
		now = time.Now()
	}
	if err == nil || err == paper.ErrMissing {
		members := r.grant.Members()
		if !ok || read.Responder == 0 || read.Responder > uint32(len(members)) ||
			!r.guard.permits(sample, r.grant, members[read.Responder-1]) {
			err = routing.ErrInvalid
		}
	}
	if stopped := ctx.Err(); stopped != nil {
		err = stopped
	} else if end, ok := ctx.Deadline(); ok && !now.Before(end) {
		err = context.DeadlineExceeded
	}
	switch {
	case err == nil:
		read.Outcome = routing.ReadAnswered
	case err == paper.ErrMissing:
		read.Outcome = routing.ReadMissing
	case errors.Is(err, context.Canceled):
		read.Outcome = routing.ReadCanceled
	case errors.Is(err, context.DeadlineExceeded):
		read.Outcome = routing.ReadDeadline
	case errors.Is(err, ErrUnavailable):
		read.Outcome = routing.ReadUnavailable
	default:
		read.Outcome = routing.ReadDenied
	}
	if read.Outcome != routing.ReadAnswered && read.Outcome != routing.ReadMissing {
		read.Responder = 0
	}
	// Completion order comes from the lock. A rolled-back time cannot
	// preserve a prior success as the last read or date a new failure.
	read.CompletedMS = 0
	if ok {
		read.CompletedMS = now.UnixMilli()
	}
	r.status.Last = &read
	return err
}

// Availability reads only the local checkpoint and the last completed read.
// Enrolled seeds and earlier responses cannot authorize any new request.
func (r *Reader) Availability(ctx context.Context) (routing.Availability, error) {
	if err := ctx.Err(); err != nil {
		return routing.Availability{}, err
	}
	if r == nil || r.host == nil || r.trust.store == nil || !r.host.Stats().Enabled ||
		r.host.NetworkID() != r.grant.Release().Network {
		return routing.Availability{}, routing.ErrInvalid
	}
	local, err := r.trust.PeerPin(ctx)
	if err != nil {
		return routing.Availability{}, err
	}
	if len(local) != 32 || !bytes.Equal(local, r.host.Contact().PublicKey) {
		return routing.Availability{}, routing.ErrInvalid
	}
	if err := r.trust.CheckActivation(ctx, r.grant.Release(), r.grant.Digest()); err != nil {
		return routing.Availability{}, err
	}
	out := r.snapshot()
	if err := ctx.Err(); err != nil {
		return routing.Availability{}, err
	}
	return out, nil
}

func (r *Reader) snapshot() routing.Availability {
	r.mu.Lock()
	defer r.mu.Unlock()
	now, ok := r.sampleLocked()
	status := r.status
	if r.guard != nil {
		status.Quarantined = r.guard.excluded.Load()
	}
	if ok {
		status.Deferred = deferredMembers(r.probes, now.wall) &^ status.Quarantined
	}
	if status.Last != nil {
		last := *status.Last
		status.Last = &last
	}
	out := routing.DescribeAvailability(r.grant, now.wall, now.estimate, ok)
	out.Reader = &status
	return out
}
