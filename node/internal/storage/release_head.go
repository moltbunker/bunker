package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
)

// AuthorizeRelease is a trusted local policy decision. The caller must pin the
// owner and release independently, check time and scope and verify provenance.
// A network request must never enroll or advance a head as a side effect.
func (s *Store) AuthorizeRelease(ctx context.Context, v release.Verified) error {
	p, previous := v.Pin(), v.Previous()
	if (p.Generation == 1) != (previous == [32]byte{}) || p.Digest == previous {
		return release.ErrInvalid
	}
	return s.updateRelease(ctx, p, previous, false, nil)
}

// RevokeRelease preserves the exact head as a tombstone. Only its approved
// immediate successor can become current. A delayed revoke cannot affect it.
func (s *Store) RevokeRelease(ctx context.Context, p release.Pin) error {
	return s.updateRelease(ctx, p, [32]byte{}, true, nil)
}

// PinActivation records a trusted operator's exact expected schedule digest.
// The caller independently verifies the signature and checks live scope.
// A network packet must never select or advance this pin.
func (s *Store) PinActivation(ctx context.Context, p release.Pin, digest [32]byte) error {
	if digest == ([32]byte{}) || digest == p.Digest {
		return release.ErrInvalid
	}
	return s.updateRelease(ctx, p, [32]byte{}, false, &digest)
}

// CheckActivation checks the current release and its schedule in one read.
func (s *Store) CheckActivation(ctx context.Context, p release.Pin, digest [32]byte) error {
	return s.checkActivation(ctx, p, digest, false)
}

// CheckActivationCandidate permits an unpinned schedule or an exact retry on
// the active local head. This read grants no authority to serve. The caller
// must still conditionally pin and verify the schedule before activation.
func (s *Store) CheckActivationCandidate(ctx context.Context, p release.Pin, digest [32]byte) error {
	return s.checkActivation(ctx, p, digest, true)
}

func (s *Store) checkActivation(ctx context.Context, p release.Pin, digest [32]byte, allowUnpinned bool) error {
	if s == nil || s.db == nil {
		return ErrState
	}
	if !validReleasePin(p) || digest == ([32]byte{}) || digest == p.Digest {
		return release.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	current, err := readReleaseActivation(ctx, statedb.New(s.db), p, false)
	if err != nil {
		return err
	}
	if allowUnpinned && current == nil {
		return nil
	}
	if !bytes.Equal(current, digest[:]) {
		return release.ErrInvalid
	}
	return nil
}

// CheckRelease checks the exact active local pin at the time of this read.
// Recheck validity and scope at the operation boundary. This local checkpoint
// assumes the locked profile has not itself been rolled back.
func (s *Store) CheckRelease(ctx context.Context, p release.Pin) error {
	if s == nil || s.db == nil {
		return ErrState
	}
	if !validReleasePin(p) {
		return release.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return matchRelease(ctx, statedb.New(s.db), p, false, nil)
}

func validReleasePin(p release.Pin) bool {
	return records.ValidNetwork(p.Network) && len(p.Network) <= 63 &&
		records.ValidIssuer(p.Owner[:]) && p.Agent != [32]byte{} && p.Digest != [32]byte{} &&
		p.Generation > 0 && p.Generation <= math.MaxInt64
}

func matchRelease(ctx context.Context, q *statedb.Queries, p release.Pin, revoked bool, activation *[32]byte) error {
	current, err := readReleaseActivation(ctx, q, p, revoked)
	if err != nil {
		return err
	}
	if activation != nil && !bytes.Equal(current, activation[:]) {
		return release.ErrInvalid
	}
	return nil
}

func readReleaseActivation(ctx context.Context, q *statedb.Queries, p release.Pin, revoked bool) ([]byte, error) {
	row, err := q.GetReleaseHead(ctx, statedb.GetReleaseHeadParams{Network: p.Network, Agent: p.Agent[:]})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, release.ErrInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("read release head: %w", err)
	}
	if row.Network != p.Network || !bytes.Equal(row.Agent, p.Agent[:]) || !bytes.Equal(row.Owner, p.Owner[:]) ||
		row.Generation != int64(p.Generation) || !bytes.Equal(row.Digest, p.Digest[:]) ||
		(row.Revoked != 0 && row.Revoked != 1) || (row.Revoked == 1) != revoked {
		return nil, release.ErrInvalid
	}
	return row.Activation, ctx.Err()
}

// The conditional write and exact readback share a BEGIN IMMEDIATE transaction.
// A no-op is a successful retry only if the requested state is already current.
func (s *Store) updateRelease(ctx context.Context, p release.Pin, previous [32]byte, revoke bool, activation *[32]byte) error {
	if s == nil || s.db == nil {
		return ErrState
	}
	if !validReleasePin(p) {
		return release.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin release decision: %w", err)
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	switch {
	case activation != nil:
		err = pinReleaseActivation(ctx, q, p, *activation)
	case revoke:
		err = revokeReleaseHead(ctx, q, p)
	default:
		err = writeReleaseHead(ctx, q, p, previous)
	}
	if err != nil {
		return fmt.Errorf("stage release decision: %w", err)
	}
	if err := matchRelease(ctx, q, p, revoke, activation); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit release decision: %w", err)
	}
	return nil
}

// Each caller must confirm the resulting checkpoint before committing.
func writeReleaseHead(ctx context.Context, q *statedb.Queries, p release.Pin, previous [32]byte) error {
	var n int64
	var err error
	if p.Generation == 1 {
		n, err = q.InitializeReleaseHead(ctx, statedb.InitializeReleaseHeadParams{
			Network: p.Network, Agent: p.Agent[:], Owner: p.Owner[:], Digest: p.Digest[:],
		})
	} else {
		n, err = q.AdvanceReleaseHead(ctx, statedb.AdvanceReleaseHeadParams{
			Network: p.Network, Agent: p.Agent[:], Owner: p.Owner[:], Generation: int64(p.Generation) - 1,
			Digest: previous[:], NextDigest: p.Digest[:],
		})
	}
	return recordReleaseChange(ctx, q, p, "approved", n, err)
}

func pinReleaseActivation(ctx context.Context, q *statedb.Queries, p release.Pin, activation [32]byte) error {
	n, err := q.PinActivation(ctx, statedb.PinActivationParams{
		Network: p.Network, Agent: p.Agent[:], Owner: p.Owner[:], Generation: int64(p.Generation),
		Digest: p.Digest[:], Activation: activation[:],
	})
	return recordReleaseChange(ctx, q, p, "activated", n, err)
}

func revokeReleaseHead(ctx context.Context, q *statedb.Queries, p release.Pin) error {
	n, err := q.RevokeReleaseHead(ctx, statedb.RevokeReleaseHeadParams{
		Network: p.Network, Agent: p.Agent[:], Owner: p.Owner[:], Generation: int64(p.Generation), Digest: p.Digest[:],
	})
	return recordReleaseChange(ctx, q, p, "revoked", n, err)
}
