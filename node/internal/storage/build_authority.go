package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage/statedb"
)

const maxBuildHead = 64 << 10

// InitializeBuildAuthority is a trusted local provisioning operation, never
// an admission fallback. The operator supplies an independent current pin.
// An existing network accepts only an identical initialization retry.
func (s *Store) InitializeBuildAuthority(ctx context.Context, anchor policy.Anchor, signedHead []byte, clock policy.Clock) (*policy.Evaluator, error) {
	if len(signedHead) == 0 || len(signedHead) > maxBuildHead {
		return nil, policy.ErrDenied
	}
	return s.openBuildAuthority(ctx, anchor, bytes.Clone(signedHead), clock)
}

// LoadBuildAuthority authenticates the persisted envelope against the exact
// independently retained anchor. A database row cannot supply its own pin.
func (s *Store) LoadBuildAuthority(ctx context.Context, expected policy.Anchor, clock policy.Clock) (*policy.Evaluator, error) {
	return s.openBuildAuthority(ctx, expected, nil, clock)
}

func (s *Store) openBuildAuthority(ctx context.Context, a policy.Anchor, initial []byte, clock policy.Clock) (*policy.Evaluator, error) {
	if !records.ValidNetwork(a.Network) || a.Generation == 0 || a.Generation > math.MaxInt64 || clock == nil {
		return nil, policy.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, q, err := s.beginBuildAuthority(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var e *policy.Evaluator
	if initial != nil {
		e, err = policy.Load(a, initial, clock)
		if err != nil {
			return nil, err
		}
		if err := q.InitializeBuildAuthority(ctx, statedb.InitializeBuildAuthorityParams{
			Network: a.Network, Owner: a.Owner[:], Audience: a.Audience[:], Generation: int64(a.Generation), Head: a.Head[:], SignedHead: initial,
		}); err != nil {
			return nil, fmt.Errorf("initialize build authority: %w", err)
		}
	}
	raw, err := buildHead(ctx, q, a)
	if err != nil {
		return nil, err
	}
	if e == nil {
		e, err = policy.Load(a, raw, clock)
	} else {
		err = e.CheckBuildCheckpoint(ctx, a, raw)
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit build authority: %w", err)
	}
	return e, nil
}

// AdvanceBuildAuthority requires one signed successor of the current
// checkpoint. A concurrent admission sees the old or the new authority in
// full. A memory-only Advance cannot change this profile's authority.
func (s *Store) AdvanceBuildAuthority(ctx context.Context, e *policy.Evaluator, next policy.Head, signature []byte) error {
	if e == nil {
		return policy.ErrDenied
	}
	_, err := s.advanceBuildAuthority(ctx, e.Anchor(), e, next, signature, nil)
	return err
}

// RenewBuildAuthority is strictly for restart after an expired head. It
// requires the independent predecessor pin and a currently valid signed
// successor. It never makes an expired head available for admissions.
func (s *Store) RenewBuildAuthority(ctx context.Context, expected policy.Anchor, next policy.Head, signature []byte, clock policy.Clock) (*policy.Evaluator, error) {
	if clock == nil || !records.ValidNetwork(expected.Network) {
		return nil, policy.ErrDenied
	}
	return s.advanceBuildAuthority(ctx, expected, nil, next, signature, clock)
}

func (s *Store) advanceBuildAuthority(ctx context.Context, old policy.Anchor, e *policy.Evaluator, next policy.Head, signature []byte, clock policy.Clock) (*policy.Evaluator, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(signature) == 0 || len(signature) > maxBuildHead || len(next.Bindings) > policy.MaxBindings {
		return nil, policy.ErrDenied
	}
	if old.Generation == 0 || old.Generation >= math.MaxInt64 || next.Generation != old.Generation+1 || next.Previous != old.Head {
		return nil, policy.ErrStale
	}
	next.Bindings = slices.Clone(next.Bindings)
	signature = bytes.Clone(signature)
	payload, err := next.Payload()
	if err != nil {
		return nil, err
	}
	updated := old
	updated.Generation++
	updated.Head = sha256.Sum256(payload)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, q, err := s.beginBuildAuthority(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	previous, err := buildHead(ctx, q, old)
	if err != nil {
		return nil, err
	}
	n, err := q.AdvanceBuildAuthority(ctx, statedb.AdvanceBuildAuthorityParams{
		Network: old.Network, Owner: old.Owner[:], Audience: old.Audience[:], Generation: int64(old.Generation),
		Head: old.Head[:], NextHead: updated.Head[:], NextSignature: signature,
	})
	if err != nil {
		return nil, fmt.Errorf("stage build authority: %w", err)
	}
	if n != 1 {
		return nil, policy.ErrStale
	}
	stored, err := buildHead(ctx, q, updated)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(stored, signature) {
		return nil, ErrState
	}
	// The final verification serializes commit with policy rotation. SQLite
	// can persist neither an invalid signature nor an incompatible predecessor.
	if e == nil {
		return policy.CommitBuildRenewal(ctx, old, previous, next, signature, clock, tx)
	}
	if err := e.CommitBuildAdvance(ctx, previous, next, signature, tx); err != nil {
		return nil, err
	}
	return e, nil
}

// CheckBuildAuthority guards the handoff to a builder. The caller must also
// verify the invocation grant immediately before the authorized operation.
func (s *Store) CheckBuildAuthority(ctx context.Context, e *policy.Evaluator) error {
	if e == nil {
		return policy.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, q, err := s.beginBuildAuthority(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkBuildHead(ctx, q, e, e.Anchor()); err != nil {
		return err
	}
	return tx.Commit()
}

func checkBuildHead(ctx context.Context, q *statedb.Queries, e *policy.Evaluator, a policy.Anchor) error {
	raw, err := buildHead(ctx, q, a)
	if err != nil {
		return err
	}
	return e.CheckBuildCheckpoint(ctx, a, raw)
}

// Hold the same BEGIN IMMEDIATE transaction for the peer pin, the head
// and any budget read or write. Never call Store.PeerPin through the pool
// while holding its only connection.
func buildHead(ctx context.Context, q *statedb.Queries, a policy.Anchor) ([]byte, error) {
	peer, err := q.GetPeerPin(ctx)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !bytes.Equal(peer, a.Audience[:])) {
		return nil, policy.ErrDenied
	}
	if err != nil {
		return nil, fmt.Errorf("read build peer: %w", err)
	}
	row, err := q.GetBuildAuthority(ctx, a.Network)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, policy.ErrStale
	}
	if err != nil {
		return nil, fmt.Errorf("read build authority: %w", err)
	}
	if row.Network != a.Network || !bytes.Equal(row.Owner, a.Owner[:]) || !bytes.Equal(row.Audience, a.Audience[:]) ||
		row.Generation <= 0 || uint64(row.Generation) != a.Generation || !bytes.Equal(row.Head, a.Head[:]) || len(row.SignedHead) == 0 || len(row.SignedHead) > maxBuildHead {
		return nil, policy.ErrStale
	}
	return row.SignedHead, nil
}

func (s *Store) beginBuildAuthority(ctx context.Context) (*sql.Tx, *statedb.Queries, error) {
	if s == nil || s.db == nil {
		return nil, nil, ErrState
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("begin build authority transaction: %w", err)
	}
	return tx, statedb.New(tx), nil
}
