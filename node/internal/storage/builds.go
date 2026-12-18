package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage/statedb"
)

// ReserveBuild consumes one local slot before execution. The budget survives
// author, builder and grant changes. An interrupted or failed build still
// consumes its slot. Only a new, authorized operation ID can spend another.
func (s *Store) ReserveBuild(ctx context.Context, e *policy.Evaluator, request policy.Request, chain []policy.SignedGrant, b BuildReservation) (BuildReceipt, error) {
	if err := ctx.Err(); err != nil {
		return BuildReceipt{}, err
	}
	if s == nil || s.db == nil {
		return BuildReceipt{}, ErrState
	}
	if e == nil || request.Phase != policy.Admission || request.Scope.Operation != policy.Build ||
		request.Scope.Class != policy.Public || request.Scope.Resource != b.Resource || request.Scope.Destination != b.Destination ||
		b.ID == (policy.Digest{}) || b.Revision == (policy.Digest{}) || b.Limit < 1 || b.Limit > 2 ||
		b.ExpectedOrdinal > b.Limit || len(chain) == 0 || len(chain) > policy.MaxDelegations+1 {
		return BuildReceipt{}, policy.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	chain = slices.Clone(chain)
	for i, g := range chain {
		if len(g.Signature) > 4096 {
			return BuildReceipt{}, policy.ErrDenied
		}
		chain[i].Signature = bytes.Clone(g.Signature)
	}
	if err := e.Check(ctx, request, chain); err != nil {
		return BuildReceipt{}, err
	}
	anchor := e.Anchor()
	owner := anchor.Owner
	// A replacement grant may recover a receipt for the exact same request.
	// Its generation and signature are verified afresh, outside the digest.
	raw, err := records.Canonical([]any{"bunker/build-admission", uint64(1), request.Network, owner,
		request.Audience, request.Principal, b.ID, b.Revision, b.Limit, request.Scope, request.Usage})
	if err != nil {
		return BuildReceipt{}, fmt.Errorf("encode build admission: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return BuildReceipt{}, fmt.Errorf("begin build admission: %w", err)
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	if err := checkBuildHead(ctx, q, e, anchor); err != nil {
		return BuildReceipt{}, err
	}
	receipt, err := stageBuild(ctx, q, owner, request, b, sha256.Sum256(raw))
	if err != nil {
		// The connection wait can outlive a grant. Do not reveal quota or
		// operation history to a principal that lost authority in the meantime.
		if errors.Is(err, ErrBuildQuota) || errors.Is(err, ErrBuildConflict) {
			if authErr := e.Check(ctx, request, chain); authErr != nil {
				return BuildReceipt{}, authErr
			}
		}
		return BuildReceipt{}, err
	}
	if !receipt.Replay {
		if err := checkBuildHead(ctx, q, e, anchor); err != nil {
			return BuildReceipt{}, err
		}
	}
	if err := e.CommitBuildAdmission(ctx, request, chain, tx); err != nil {
		return BuildReceipt{}, fmt.Errorf("commit build admission: %w", err)
	}
	return receipt, nil
}

func stageBuild(ctx context.Context, q *statedb.Queries, owner policy.Key, r policy.Request, b BuildReservation, digest policy.Digest) (BuildReceipt, error) {
	key := statedb.BuildByOperationParams{
		Network: r.Network, Owner: owner[:], Author: r.Principal[:], OperationID: b.ID[:],
	}
	prior, err := q.BuildByOperation(ctx, key)
	replay := err == nil
	if !replay && !errors.Is(err, sql.ErrNoRows) {
		return BuildReceipt{}, fmt.Errorf("read build reservation: %w", err)
	}
	if replay && (!bytes.Equal(prior.Revision, b.Revision[:]) || !bytes.Equal(prior.RequestDigest, digest[:])) {
		return BuildReceipt{}, ErrBuildConflict
	}
	spent, err := buildSpent(ctx, q, r.Network, owner, b)
	if err != nil {
		return BuildReceipt{}, err
	}
	if replay {
		if prior.Ordinal < 1 || prior.Ordinal > spent {
			return BuildReceipt{}, ErrState
		}
		if b.ExpectedOrdinal != 0 && prior.Ordinal != int64(b.ExpectedOrdinal) {
			return BuildReceipt{}, ErrBuildConflict
		}
		return BuildReceipt{Ordinal: uint32(prior.Ordinal), Replay: true}, nil
	}
	if spent >= int64(b.Limit) {
		return BuildReceipt{}, ErrBuildQuota
	}
	if b.ExpectedOrdinal != 0 && spent+1 != int64(b.ExpectedOrdinal) {
		return BuildReceipt{}, ErrBuildConflict
	}
	n, err := q.ChargeBuild(ctx, statedb.ChargeBuildParams{
		Network: r.Network, Owner: owner[:], Revision: b.Revision[:], Ceiling: int64(b.Limit),
	})
	if err != nil {
		return BuildReceipt{}, fmt.Errorf("charge build quota: %w", err)
	}
	if n != 1 {
		return BuildReceipt{}, ErrState
	}
	n, err = q.RecordBuild(ctx, statedb.RecordBuildParams{
		Network: r.Network, Owner: owner[:], Revision: b.Revision[:], Ordinal: spent + 1,
		Author: r.Principal[:], OperationID: b.ID[:], RequestDigest: digest[:],
	})
	if err != nil {
		return BuildReceipt{}, fmt.Errorf("record build reservation: %w", err)
	}
	if n != 1 {
		return BuildReceipt{}, ErrState
	}
	// Confirm both rows before returning a fresh launch opportunity.
	got, err := q.BuildByOperation(ctx, key)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return BuildReceipt{}, fmt.Errorf("confirm build reservation: %w", err)
	}
	if got.Ordinal != spent+1 || !bytes.Equal(got.Revision, b.Revision[:]) || !bytes.Equal(got.RequestDigest, digest[:]) {
		return BuildReceipt{}, ErrState
	}
	current, err := buildSpent(ctx, q, r.Network, owner, b)
	if err != nil {
		return BuildReceipt{}, err
	}
	if current != got.Ordinal {
		return BuildReceipt{}, ErrState
	}
	return BuildReceipt{Ordinal: uint32(current)}, nil
}

// Fail closed if receipts and the durable counter no longer agree.
func buildSpent(ctx context.Context, q *statedb.Queries, network string, owner policy.Key, b BuildReservation) (int64, error) {
	budget, err := q.BuildQuotaForRevision(ctx, statedb.BuildQuotaForRevisionParams{
		Network: network, Owner: owner[:], Revision: b.Revision[:],
	})
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("read build quota: %w", err)
	}
	if err == nil {
		if budget.Ceiling < 1 || budget.Ceiling > 2 || budget.Spent < 1 || budget.Spent > budget.Ceiling {
			return 0, ErrState
		}
		if budget.Ceiling != int64(b.Limit) {
			return 0, ErrBuildConflict
		}
	}
	ordinals, err := q.BuildOrdinals(ctx, statedb.BuildOrdinalsParams{
		Network: network, Owner: owner[:], Revision: b.Revision[:],
	})
	if err != nil {
		return 0, fmt.Errorf("read build ordinals: %w", err)
	}
	if int64(len(ordinals)) != budget.Spent {
		return 0, ErrState
	}
	for i, ordinal := range ordinals {
		if ordinal != int64(i+1) {
			return 0, ErrState
		}
	}
	return budget.Spent, nil
}
