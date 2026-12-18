package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
)

// AuthorizeReader records an explicit operator decision after local verification
// of both signed approvals. Only outbound reads consult this ledger. A network
// response must never initialize or advance it.
func (s *Store) AuthorizeReader(ctx context.Context, v release.Verified, activation [32]byte) error {
	p, previous := v.Pin(), v.Previous()
	if (p.Generation == 1) != (previous == [32]byte{}) || p.Digest == previous {
		return release.ErrInvalid
	}
	return s.updateReader(ctx, p, activation, readerDecision{previous: previous, issued: v.Issued()})
}

// ImportReader requires every signed link from the independently pinned
// genesis to this live grant. Never install a historical release as active.
func (s *Store) ImportReader(ctx context.Context, v release.Verified, activation [32]byte, history release.History) error {
	p := v.Pin()
	ancestors := history.Ancestors(p)
	if len(ancestors) == 0 || uint64(len(ancestors))+1 != p.Generation || ancestors[len(ancestors)-1].Digest != v.Previous() {
		return release.ErrInvalid
	}
	return s.updateReader(ctx, p, activation, readerDecision{previous: v.Previous(), issued: v.Issued(), ancestors: ancestors})
}

// RevokeReader leaves an immutable tombstone for this release generation.
func (s *Store) RevokeReader(ctx context.Context, p release.Pin, activation [32]byte) error {
	return s.updateReader(ctx, p, activation, readerDecision{revoke: true})
}

func readerParams(p release.Pin, activation [32]byte) (statedb.MatchReaderParams, error) {
	if !validReleasePin(p) || activation == [32]byte{} || activation == p.Digest {
		return statedb.MatchReaderParams{}, release.ErrInvalid
	}
	return statedb.MatchReaderParams{Network: p.Network, Agent: p.Agent[:], Owner: p.Owner[:], Generation: int64(p.Generation), Digest: p.Digest[:], Activation: activation[:]}, nil
}

func matchReader(ctx context.Context, q *statedb.Queries, params statedb.MatchReaderParams, revoked bool, issued int64) error {
	value, err := q.MatchReader(ctx, params)
	if errors.Is(err, sql.ErrNoRows) {
		return release.ErrInvalid
	}
	if err != nil {
		return fmt.Errorf("read public reader checkpoint: %w", err)
	}
	if (value.Revoked != 0 && value.Revoked != 1) || (value.Revoked == 1) != revoked ||
		value.Issued <= 0 || issued != 0 && issued != value.Issued {
		return release.ErrInvalid
	}
	return ctx.Err()
}

// CheckReader also refuses conflicting or revoked provider checkpoints in
// this profile. A read approval can never override an existing local denial.
func (s *Store) CheckReader(ctx context.Context, p release.Pin, activation [32]byte) error {
	if s == nil || s.db == nil {
		return ErrState
	}
	params, err := readerParams(p, activation)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return matchReader(ctx, statedb.New(s.db), params, false, 0)
}

type readerDecision struct {
	previous  [32]byte
	issued    int64
	revoke    bool
	ancestors []release.Pin
}

func (s *Store) updateReader(ctx context.Context, p release.Pin, activation [32]byte, d readerDecision) error {
	if s == nil || s.db == nil {
		return ErrState
	}
	params, err := readerParams(p, activation)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin public reader decision: %w", err)
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	from := int64(p.Generation) - 1
	if len(d.ancestors) != 0 {
		current, err := q.ReaderCheckpoint(ctx, statedb.ReaderCheckpointParams{Network: p.Network, Agent: p.Agent[:]})
		switch {
		case errors.Is(err, sql.ErrNoRows):
			from = 0
		case err != nil:
			return fmt.Errorf("read prior reader decision: %w", err)
		case current.Generation < 1 || current.Generation > int64(p.Generation):
			return release.ErrInvalid
		case current.Generation < int64(p.Generation):
			// Compare-and-set against the exact ancestor, including its
			// owner. A competing branch cannot advance this profile.
			from = current.Generation
			d.previous = d.ancestors[from-1].Digest
		}
	}
	var advanced int64
	switch {
	case d.revoke:
		err = q.RevokeReader(ctx, statedb.RevokeReaderParams(params))
	case from == 0:
		err = q.InitializeReader(ctx, statedb.InitializeReaderParams{
			Network: p.Network, Agent: p.Agent[:], Owner: p.Owner[:], Generation: int64(p.Generation),
			Digest: p.Digest[:], Activation: activation[:], Issued: d.issued,
		})
	default:
		advanced, err = q.AdvanceReader(ctx, statedb.AdvanceReaderParams{
			Network: p.Network, Agent: p.Agent[:], Owner: p.Owner[:], Generation: from, Digest: d.previous[:],
			NextGeneration: int64(p.Generation), NextDigest: p.Digest[:], NextActivation: activation[:], NextIssued: d.issued,
		})
	}
	if err != nil {
		return fmt.Errorf("stage public reader decision: %w", err)
	}
	if err = matchReader(ctx, q, params, d.revoke, d.issued); err != nil {
		return err
	}
	// Keep the evidence for an exact retry or revocation. A new approved
	// activation has its own receipts and cannot inherit an old exclusion.
	if advanced == 1 {
		if err = q.ForgetSupersededConflicts(ctx, statedb.ForgetSupersededConflictsParams{
			Network: params.Network, Agent: params.Agent, Activation: params.Activation,
		}); err != nil {
			return fmt.Errorf("advance reader evidence: %w", err)
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit public reader decision: %w", err)
	}
	return nil
}
