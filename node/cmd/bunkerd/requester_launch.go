package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider/leases"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

func (s *requesterSession) MatchesReadiness(network string, id *peer.Identity) bool {
	return s.readiness.MatchesReadiness(network, id)
}

// ProbeReadiness dispatches the first slot locally. The invited remote
// providers cannot ask this node to execute probes on their behalf.
func (s *requesterSession) ProbeReady(ctx context.Context, key []byte, p peer.Probe) ([]byte, error) {
	if !bytes.Equal(key, s.members[0].Slot.Requester[:]) || s.life.Err() != nil || !s.enter() {
		return nil, leases.ErrDenied
	}
	defer s.leave()
	return s.readiness.ProbeReady(ctx, key, p)
}

// Allow an optional third claim a short grace period after two verified
// replies. Leave time for the journal and control response. Every probe
// honors cancellation, including stream resets and local worker teardown.
func probeCandidates(parent context.Context, probe func(context.Context, int) routing.Observation) [3]routing.Observation {
	var out [3]routing.Observation
	end, ok := parent.Deadline()
	if !ok {
		end = time.Now().Add(15 * time.Second)
	}
	ctx, cancel := context.WithDeadline(parent, end.Add(-500*time.Millisecond))
	defer cancel()
	if ctx.Err() != nil {
		return out
	}
	finished := make(chan bool, len(out))
	var wg sync.WaitGroup
	for i := range out {
		wg.Go(func() {
			out[i] = probe(ctx, i)
			finished <- len(out[i].Signed) > 0
		})
	}
	ready := 0
	for i := range out {
		if <-finished {
			ready++
			if ready == 2 && i == 1 {
				timer := time.AfterFunc(1500*time.Millisecond, cancel)
				defer timer.Stop()
			}
		}
	}
	wg.Wait()
	return out
}

func (s *requesterSession) collectReview(ctx context.Context, h *p2p.Host, caller string) (*requesterReview, error) {
	var zero *requesterReview
	if len(s.members) != 3 && len(s.members) != 4 {
		return zero, errRequester
	}
	var receipts [4][]byte
	members := make([]routing.Member, len(s.members))
	for i, m := range s.members {
		k := storage.LeaseIntent{Caller: caller, Deployment: s.deployment, LeaseID: m.Slot.ID, PlanDigest: s.release.PlanDigest(), Endpoint: m.Endpoint}
		proposal, receipt, err := s.db.StageLease(ctx, k, nil)
		if err != nil {
			return zero, err
		}
		if _, err := peer.VerifyLease(m.Slot, proposal, receipt, time.Now()); err != nil {
			return zero, err
		}
		receipts[i] = receipt
		members[i] = routing.Member{Slot: m.Slot, Endpoint: m.Endpoint, Receipt: sha256.Sum256(receipt)}
	}

	prepared := s.db.PreparedLaunch
	finalSlot := 0
	if len(members) == 4 {
		prepared = s.db.PreparedHandover
		finalSlot = 3
	}
	schedule, prior, err := prepared(ctx, caller, s.deployment, s.release)
	switch {
	case errors.Is(err, storage.ErrIntentMissing):
		schedule = routing.Schedule{Release: s.release.Pin(), Plan: s.release.PlanDigest(), Deployment: s.deployment, Members: members,
			ExpiresMS: min(members[finalSlot].Slot.EndsMS, members[1].Slot.EndsMS, members[2].Slot.EndsMS)}
	case err != nil:
		return zero, err
	case !slices.Equal(schedule.Members, members):
		return zero, errRequester
	}

	// Collect the two mandatory retention claims before requesting Wasmtime
	// probes. Each batch has a fixed upper bound and joins all its requests.
	var claims [3]routing.Claims
	var wg sync.WaitGroup
	if err := s.checkPlacement(ctx, caller); err != nil {
		return zero, err
	}
	for i := 1; i < len(claims); i++ {
		wg.Go(func() {
			p, signed, err := h.ProbeRetentionFor(ctx, s.contacts[i], members[i].Slot, receipts[i], s.release.Component(), s.release.Size())
			if err == nil {
				claims[i].Retained = routing.Observation{Probe: p, Signed: signed}
			}
		})
	}
	wg.Wait()
	if len(claims[1].Retained.Signed) == 0 || len(claims[2].Retained.Signed) == 0 {
		return zero, errRequester
	}
	if err := s.checkPlacement(ctx, caller); err != nil {
		return zero, err
	}
	ready := probeCandidates(ctx, func(call context.Context, i int) routing.Observation {
		p, signed, err := h.ProbeReadiness(call, s.contacts[i], members[i].Slot, receipts[i])
		if err != nil {
			return routing.Observation{}
		}
		return routing.Observation{Probe: p, Signed: signed}
	})
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	for i := range claims {
		claims[i].Ready = ready[i]
	}
	// Only the first issue can authorize a new decision in the owner
	// journal. Later probes may recover an existing signature decision.
	if prior == ([32]byte{}) {
		schedule.IssuedMS = time.Now().UnixMilli()
	}
	review := &requesterReview{skew: s.skew}
	if len(members) == 4 {
		review.proofSummary, err = s.db.ReviewHandover(ctx, caller, s.release, s.approval, schedule, claims)
	} else {
		review.proofSummary, err = s.db.ReviewLaunch(ctx, caller, s.release, s.approval, schedule, claims)
	}
	if err != nil {
		return zero, err
	}
	if prior != ([32]byte{}) && review.Digest() != prior {
		return zero, errRequester
	}
	return review, nil
}

func (s *requesterSession) prepareLaunch(parent context.Context, h *p2p.Host, caller, deployment string, selection [32]byte) ([32]byte, []byte, error) {
	var zero [32]byte
	if parent.Err() != nil || s.life.Err() != nil || deployment != s.deployment || selection != s.digest ||
		!s.staging || !s.reserved.Load() || s.source.Load() == nil || !s.ad.Occupied() || !h.CanRequestLeases() ||
		!s.matches(h.Contact(), s.members) || !s.enter() {
		return zero, nil, errRequester
	}
	defer s.leave()
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	stop := context.AfterFunc(s.life, cancel)
	defer stop()
	if err := s.checkPlacement(ctx, caller); err != nil {
		return zero, nil, err
	}

	review := s.review.Load()
	if !review.current() {
		var err error
		review, err = s.collectReview(ctx, h, caller)
		if err != nil {
			return zero, nil, err
		}
	}
	if err := s.manager.CheckClock(ctx); err != nil {
		return zero, nil, err
	}
	digest := review.Digest()
	// Preserve this exact local transcript across a lost SQLite or RPC
	// acknowledgement. Every retry still checks the durable proposal and
	// receipts before returning the packet or accepting any signature.
	s.review.Store(review)
	packet, err := review.prepare(ctx, s.db, caller)
	if err != nil {
		return zero, nil, err
	}
	if s.manager.CheckClock(ctx) != nil || s.life.Err() != nil {
		return zero, nil, errRequester
	}
	return digest, packet, nil
}

func (s *requesterSession) commitLaunch(parent context.Context, caller, deployment string, selection, activation [32]byte, approval []byte) error {
	if parent.Err() != nil || s.life.Err() != nil || deployment != s.deployment || selection != s.digest ||
		!s.ad.Occupied() || !s.enter() {
		return errRequester
	}
	defer s.leave()
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	stop := context.AfterFunc(s.life, cancel)
	defer stop()
	if err := s.manager.CheckClock(ctx); err != nil {
		return err
	}
	if review := s.review.Load(); s.reserved.Load() && review.current() && review.Digest() == activation &&
		s.checkPlacement(ctx, caller) == nil {
		if err := s.manager.CheckClock(ctx); err != nil {
			return err
		}
		if err := review.commit(ctx, s.db, caller, activation, approval); err != nil {
			return err
		}
	}
	// Acknowledgements, including retries after process death or expiry of
	// the proofs, must match the exact bytes that were durably committed.
	if err := s.manager.CheckClock(ctx); err != nil {
		return err
	}
	signer, members, digest, signed, err := committedSelection(ctx, s.db, deployment, selection, s.release, s.skew)
	if err != nil || caller != signer || !slices.Equal(members, s.members) || activation != digest ||
		!bytes.Equal(approval, signed) || s.life.Err() != nil {
		return errRequester
	}
	return s.manager.CheckClock(ctx)
}
