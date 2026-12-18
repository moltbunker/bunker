//go:build darwin || linux

package storage

import (
	"context"
	"time"

	"bunker.local/node/internal/storage/statedb"
)

func (p RejoinPin) read(ctx context.Context, q *statedb.Queries) (*committedRequester, error) {
	return readRequesterDecision(ctx, q, p.Deployment, p.Selection, p.Release, true, p.Skew, &p.Activation)
}

// OpenRejoiningRequester rejects an uncommitted or mismatched selection
// before changing the boot generation. No serving reservation is acquired.
func OpenRejoiningRequester(ctx context.Context, dir string, pin RejoinPin) (*Store, error) {
	return openRequesterChecked(ctx, dir, func(q *statedb.Queries) error {
		_, err := pin.read(ctx, q)
		return err
	})
}

// RejoinHandover authenticates A's historical receipt and the current
// selection together, advancing the lease clock to fence a stale restart.
func (s *Store) RejoinHandover(ctx context.Context, pin RejoinPin) ([]byte, error) {
	if s == nil || s.db == nil {
		return nil, ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var signed []byte
	_, err := s.intentTx(ctx, func(q *statedb.Queries) (Intent, error) {
		d, err := pin.read(ctx, q)
		if err != nil {
			return Intent{}, err
		}
		if err := advanceSelectionClock(ctx, q, d.observed); err != nil {
			return Intent{}, err
		}
		signed = d.approval
		return d.intent, nil
	})
	if err != nil {
		return nil, err
	}
	return signed, nil
}
