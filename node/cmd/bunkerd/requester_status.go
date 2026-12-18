package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

// Inspect reports a locally verified decision without dialing the peers.
// Only a fresh transcript from this boot can supply counts. A signature
// alone says nothing about whether an installation is currently reachable.
func (s *providerSession) inspectLaunch(ctx context.Context, db *storage.Store, caller, deployment string, selection [32]byte, v release.Verified, review *requesterReview, skew time.Duration) (api.LaunchStatus, error) {
	var zero api.LaunchStatus
	if err := s.manager.CheckClock(ctx); err != nil {
		return zero, err
	}
	prepared := db.PreparedLaunch
	if skew > 0 {
		prepared = db.PreparedHandover
	}
	schedule, digest, err := prepared(ctx, caller, deployment, v)
	if errors.Is(err, storage.ErrIntentMissing) {
		// A missing proposal is normal before review only if the original
		// selection is still pending and no launch or activation already exists.
		if skew > 0 {
			_, err = db.LoadHandover(ctx, deployment, selection, v)
		} else {
			_, err = db.LoadPlacement(ctx, deployment, selection, v)
		}
		if err != nil {
			return zero, err
		}
		return zero, nil
	}
	if err != nil {
		return zero, err
	}
	out := api.LaunchStatus{Release: v.Pin().Digest, Selection: selection, Activation: digest}
	if skew > 0 {
		if len(schedule.Members) != 4 {
			return zero, errRequester
		}
		out.HandoverMS = schedule.Members[3].Slot.StartsMS
		out.ScheduleExpiresMS = schedule.ExpiresMS
		out.ClockErrorMS = skew.Milliseconds()
	}
	if err := db.CheckPlacement(ctx, caller, deployment, selection, v); err != nil {
		principal, _, pinned, signed, err := committedSelection(ctx, db, deployment, selection, v, skew)
		if err != nil || caller != principal || pinned != digest {
			return zero, errRequester
		}
		out.Approval = sha256.Sum256(signed)
		if !review.matches(ctx, pinned, signed) {
			review = nil
		}
	}
	if review.current() && review.Digest() == digest {
		// The immutable owner packet carries the raw proof deadline.
		// Clients must retire displayed counts at the earlier local cutoff.
		out.ValidUntilMS = review.ValidUntilMS() - review.skew.Milliseconds()
		for _, copy := range review.Copies() {
			if copy.ReadyUntilMS > 0 {
				out.Ready++
			}
			if copy.RetentionProofUntilMS > 0 {
				out.Retained++
			}
		}
	}
	if err := s.manager.CheckClock(ctx); err != nil {
		return zero, err
	}
	return out, ctx.Err()
}

func committedSelection(ctx context.Context, db *storage.Store, deployment string, selection [32]byte, v release.Verified, skew time.Duration) (string, []routing.SelectionMember, [32]byte, []byte, error) {
	if skew > 0 {
		caller, members, digest, signed, err := db.LoadCommittedHandover(ctx, deployment, selection, v, skew)
		return caller, members[:], digest, signed, err
	}
	caller, members, digest, signed, err := db.LoadCommittedPlacement(ctx, deployment, selection, v)
	return caller, members[:], digest, signed, err
}
