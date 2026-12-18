package storage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage/statedb"
)

// PeerPin is public metadata. No secret is ever passed to the store.
func (s *Store) PeerPin(ctx context.Context) (ed25519.PublicKey, error) {
	return peerPin(ctx, s.db)
}

func peerPin(ctx context.Context, db *sql.DB) (ed25519.PublicKey, error) {
	pub, err := statedb.New(db).GetPeerPin(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read peer pin: %w", err)
	}
	if !records.ValidIssuer(pub) {
		return nil, ErrState
	}
	return ed25519.PublicKey(pub), nil
}
func (s *Store) BindPeer(ctx context.Context, pub ed25519.PublicKey) error {
	if !records.ValidIssuer(pub) {
		return ErrState
	}
	if err := statedb.New(s.db).PinFirstPeer(ctx, pub); err != nil {
		return fmt.Errorf("pin peer: %w", err)
	}
	existing, err := s.PeerPin(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(existing, pub) {
		return ErrState
	}
	return recordEnrollment(s.dir, existing)
}
