//go:build darwin || linux

package storage

import (
	"context"
	"errors"
	"time"
)

// CheckStoppedPeer requires the caller to hold the exclusive profile lock.
// The supplied public key must match both the enrollment fingerprint and the
// peer pin of the clean, current database. Never begin a boot or a migration.
func CheckStoppedPeer(ctx context.Context, dir string, key [32]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p, err := stoppedPrefetchProfile(dir, key)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	db, err := p.readOnly(ctx)
	if err != nil {
		return err
	}
	return errors.Join(db.Close(), ctx.Err())
}
