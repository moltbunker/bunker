package main

import (
	"context"
	"time"

	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

// The two profiles share the initial three proof slots. Storage accepts
// only the corresponding concrete routing type for a launch transaction.
type proofSummary interface {
	Digest() [32]byte
	ValidUntilMS() int64
	Copies() [3]routing.CopyStatus
	Fresh(time.Time) bool
}

type requesterReview struct {
	proofSummary
	skew time.Duration
}

func (r *requesterReview) current() bool {
	return r != nil && r.proofSummary != nil && r.Fresh(time.Now().Add(r.skew))
}

func (r *requesterReview) prepare(ctx context.Context, db *storage.Store, caller string) ([]byte, error) {
	switch v := r.proofSummary.(type) {
	case routing.LaunchReview:
		return db.PrepareLaunch(ctx, caller, v, v.Digest())
	case routing.HandoverReview:
		return db.PrepareHandover(ctx, caller, v, v.Digest(), r.skew)
	default:
		return nil, errRequester
	}
}

func (r *requesterReview) commit(ctx context.Context, db *storage.Store, caller string, activation [32]byte, approval []byte) error {
	switch v := r.proofSummary.(type) {
	case routing.LaunchReview:
		return db.CommitLaunch(ctx, caller, v, activation, approval)
	case routing.HandoverReview:
		return db.CommitHandover(ctx, caller, v, activation, approval, r.skew)
	default:
		return errRequester
	}
}

// Only fresh claims from this boot and this precise evidence packet can
// supply counts. A durable approval by itself establishes no current health.
func (r *requesterReview) matches(ctx context.Context, activation [32]byte, approval []byte) bool {
	if !r.current() {
		return false
	}
	switch v := r.proofSummary.(type) {
	case routing.LaunchReview:
		_, err := v.Approval(ctx, activation, approval)
		return err == nil
	case routing.HandoverReview:
		_, err := v.Approval(ctx, activation, approval, r.skew)
		return err == nil
	default:
		return false
	}
}
