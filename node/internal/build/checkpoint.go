package build

import (
	"context"
	"errors"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage"
)

// Checkpoint is the independently pinned head verified against the frozen
// recipe. It is not evidence that the controller has accepted this head.
func (v VerifiedPaper) Checkpoint() policy.Anchor { return v.anchor }

// AcceptCheckpoint is an explicit local operator action. Never call it as a
// fallback from admission. Generation one may only initialize an empty ledger
// or confirm the identical head. All other changes require the pinned parent.
func (v *VerifiedPaper) AcceptCheckpoint(ctx context.Context, db *storage.Store, clock policy.Clock) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if v == nil || db == nil || clock == nil || v.verifiedAt <= 0 || clock.Now().Unix() < v.verifiedAt {
		return policy.ErrDenied
	}
	current := v.anchor
	if current.Generation == 1 {
		_, err := db.InitializeBuildAuthority(ctx, current, v.signedHead, clock)
		return err
	}
	if current.Generation < 2 || v.head.Previous == (policy.Digest{}) {
		return policy.ErrDenied
	}
	// A retry after a lost response must also work after a restart.
	if _, err := db.LoadBuildAuthority(ctx, current, clock); !errors.Is(err, policy.ErrStale) {
		return err
	}
	parent := current
	parent.Generation--
	parent.Head = v.head.Previous
	previous, err := db.LoadBuildAuthority(ctx, parent, clock)
	if err == nil {
		return db.AdvanceBuildAuthority(ctx, previous, v.head, v.signedHead)
	}
	if !errors.Is(err, policy.ErrStale) {
		return err
	}
	// Renewal reauthenticates the exact predecessor inside the transaction
	// and requires that it really has expired.
	_, err = db.RenewBuildAuthority(ctx, parent, v.head, v.signedHead, clock)
	return err
}
