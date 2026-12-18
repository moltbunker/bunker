//go:build darwin || linux

package storage

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
	"bunker.local/node/internal/wasmapp"
)

// CheckWasmCandidate refuses a stale, conflicting or unknown successor
// before fetching or executing code. The eventual write rechecks the head.
func (s *Store) CheckWasmCandidate(ctx context.Context, p release.Pin, previous [32]byte) error {
	if s == nil || s.db == nil || p.Network != "wasm" || !validReleasePin(p) || p.Digest == previous || (p.Generation == 1) != (previous == [32]byte{}) {
		return release.ErrInvalid
	}
	q := statedb.New(s.db)
	row, err := q.GetReleaseHead(ctx, statedb.GetReleaseHeadParams{Network: p.Network, Agent: p.Agent[:]})
	if errors.Is(err, sql.ErrNoRows) {
		if p.Generation == 1 {
			return nil
		}
		return release.ErrInvalid
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(row.Owner, p.Owner[:]) || row.Revoked != 0 {
		return release.ErrInvalid
	}
	if row.Generation == int64(p.Generation) && bytes.Equal(row.Digest, p.Digest[:]) ||
		row.Generation == int64(p.Generation)-1 && bytes.Equal(row.Digest, previous[:]) {
		return nil
	}
	return release.ErrInvalid
}

// StageWasm is a local operator action after the provider's canary succeeds.
// A signed release never authorizes serving. The application service checks
// the exact owner activation on every request without mutating this head.
func (s *Store) StageWasm(ctx context.Context, signed []byte, p release.Pin) error {
	r, err := wasmapp.VerifyRelease(signed, p.Owner, p.Digest, time.Now())
	if err != nil || p.Network != r.Network || p.Agent != r.Agent || p.Generation != r.Generation || p.Digest == r.Previous {
		return release.ErrInvalid
	}
	return s.updateRelease(ctx, p, r.Previous, false, nil)
}
