package storage

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"

	"bunker.local/node/internal/storage/statedb"
)

// ControlPins contains fingerprints only. A zero lifecycle pin means the
// operator has never enabled that optional role on this profile.
type ControlPins struct {
	CLI, Desktop, Lifecycle [sha256.Size]byte
}

func (p ControlPins) valid() bool {
	return p.CLI != [sha256.Size]byte{} && p.Desktop != [sha256.Size]byte{} &&
		p.CLI != p.Desktop && p.Lifecycle != p.CLI && p.Lifecycle != p.Desktop
}

func readControlPins(ctx context.Context, q *statedb.Queries) (ControlPins, error) {
	row, err := q.ControlPins(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return ControlPins{}, nil
	}
	if err != nil {
		return ControlPins{}, err
	}
	if len(row.CliPin) != sha256.Size || len(row.DesktopPin) != sha256.Size ||
		(row.LifecyclePin != nil && len(row.LifecyclePin) != sha256.Size) {
		return ControlPins{}, ErrState
	}
	p := ControlPins{CLI: [sha256.Size]byte(row.CliPin), Desktop: [sha256.Size]byte(row.DesktopPin)}
	if row.LifecyclePin != nil {
		p.Lifecycle = [sha256.Size]byte(row.LifecyclePin)
		if p.Lifecycle == [sha256.Size]byte{} {
			return ControlPins{}, ErrState
		}
	}
	if !p.valid() {
		return ControlPins{}, ErrState
	}
	return p, nil
}

// ControlEnrollment reports whether existing credentials are mandatory.
// Older databases can already hold intents under the CLI credential's
// fingerprint. Never provision a replacement caller for those intents.
func (s *Store) ControlEnrollment(ctx context.Context) (ControlPins, bool, error) {
	q := statedb.New(s.db)
	p, err := readControlPins(ctx, q)
	if err != nil || p != (ControlPins{}) {
		return p, true, err
	}
	prior, err := q.OtherIntentCaller(ctx, "")
	return p, prior != 0, err
}

// BindControl atomically pins the CLI and desktop identities. The sole
// permitted later addition is first-time enrollment of the lifecycle role.
// Disabling an optional role leaves its original binding in place.
func (s *Store) BindControl(ctx context.Context, requested ControlPins) error {
	if !requested.valid() {
		return ErrState
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	q := statedb.New(tx)
	existing, err := readControlPins(ctx, q)
	if err != nil {
		return err
	}
	if existing == (ControlPins{}) {
		caller := "cli-" + hex.EncodeToString(requested.CLI[:])
		other, err := q.OtherIntentCaller(ctx, caller)
		if err != nil || other != 0 {
			return ErrState
		}
		var optional []byte
		if requested.Lifecycle != [sha256.Size]byte{} {
			optional = requested.Lifecycle[:]
		}
		n, err := q.EnrollControl(ctx, statedb.EnrollControlParams{CliPin: requested.CLI[:], DesktopPin: requested.Desktop[:], LifecyclePin: optional})
		if err != nil || n != 1 {
			return ErrState
		}
	} else {
		if requested.CLI != existing.CLI || requested.Desktop != existing.Desktop {
			return ErrState
		}
		if requested.Lifecycle != [sha256.Size]byte{} && requested.Lifecycle != existing.Lifecycle {
			if existing.Lifecycle != [sha256.Size]byte{} {
				return ErrState
			}
			n, err := q.AddLifecyclePin(ctx, requested.Lifecycle[:])
			if err != nil || n != 1 {
				return ErrState
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return tx.Commit()
}
