//go:build darwin || linux

// Package backup coordinates consented storage of signed, encrypted
// checkpoints on explicitly invited provider nodes.
package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/storage"
)

// Provider accepts only individually approved leases. The sum of partial
// transfers is bounded by the operator's total capacity. An interrupted client can resend
// the same prefix. On process loss only a full committed object survives.
type Provider struct {
	db       *storage.Store
	id       *peer.Identity
	network  string
	capacity int64
	now      func() time.Time
	holds    map[policy.Digest]recovery.Hold
	busy     chan struct{}
	last     int64
	partial  map[policy.Digest][]byte
}

func NewProvider(db *storage.Store, id *peer.Identity, network string, capacity int64, clock func() time.Time, accepted ...recovery.Hold) (*Provider, error) {
	if db == nil || id == nil || clock == nil || capacity < 1 || capacity > storage.MaxBackupStorage ||
		len(accepted) == 0 || len(accepted) > 64 {
		return nil, recovery.ErrPlacement
	}
	svc := &Provider{db: db, id: id, network: network, capacity: capacity, now: clock, last: clock().Unix(),
		partial: make(map[policy.Digest][]byte), holds: make(map[policy.Digest]recovery.Hold), busy: make(chan struct{}, 1)}
	var total uint64
	leases := map[policy.Digest]bool{}
	for _, h := range accepted {
		a, key := h.Agreement(), h.Provider()
		if !a.Active(svc.last) || a.Placement().Network != network || !bytes.Equal(key[:], id.Public()) || leases[h.Lease()] {
			return nil, recovery.ErrPlacement
		}
		total += a.Placement().Size
		if total > uint64(capacity) {
			return nil, recovery.ErrPlacement
		}
		leases[h.Lease()] = true
		svc.holds[h.ID()] = h
	}
	return svc, nil
}

func (s *Provider) MatchesBackup(network string, id *peer.Identity) bool {
	return s != nil && network == s.network && id != nil && id == s.id
}

func (s *Provider) check(h recovery.Hold) bool {
	now := s.now().Unix()
	if now < s.last {
		return false
	}
	s.last = now
	return h.Agreement().Active(now)
}

func (s *Provider) ExchangeBackup(ctx context.Context, key []byte, r p2p.BackupRequest) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h, ok := s.holds[r.Hold]
	p := h.Agreement().Placement()
	if !ok || !r.Valid() || !bytes.Equal(key, p.Requester[:]) || uint64(r.Offset) >= p.Size {
		return nil, recovery.ErrPlacement
	}
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		return nil, p2p.ErrBusy
	}
	if !s.check(h) {
		return nil, recovery.ErrPlacement
	}
	var out []byte
	var err error
	if r.Action == p2p.BackupPut {
		out, err = s.storeChunk(ctx, h, r)
	} else {
		raw, e := s.db.ReadBackup(ctx, h, s.now)
		if e != nil || !s.check(h) || ctx.Err() != nil {
			return nil, recovery.ErrPlacement
		}
		switch r.Action {
		case p2p.BackupRead:
			out = bytes.Clone(raw[int(r.Offset):min(len(raw), int(r.Offset)+p2p.BackupChunkSize)])
		case p2p.BackupProve:
			out, err = s.id.SignBackup(h, r.Challenge, raw, s.last)
		default:
			return nil, recovery.ErrPlacement
		}
	}
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if !s.check(h) {
		return nil, recovery.ErrPlacement
	}
	return out, nil
}

func (s *Provider) storeChunk(ctx context.Context, h recovery.Hold, r p2p.BackupRequest) ([]byte, error) {
	size, offset := int(h.Agreement().Placement().Size), int(r.Offset)
	if len(r.Data) != min(p2p.BackupChunkSize, size-offset) {
		return nil, recovery.ErrPlacement
	}
	prefix := s.partial[r.Hold]
	end := offset + len(r.Data)
	digest := sha256.Sum256(r.Data)
	if offset < len(prefix) {
		if end <= len(prefix) && bytes.Equal(prefix[offset:end], r.Data) {
			return digest[:], nil
		}
		delete(s.partial, r.Hold)
		return nil, recovery.ErrPlacement
	}
	if offset != len(prefix) {
		return nil, recovery.ErrPlacement
	}
	if offset == 0 {
		prefix = make([]byte, 0, size)
	}
	prefix = append(prefix, r.Data...)
	if end < size {
		s.partial[r.Hold] = prefix
	} else {
		delete(s.partial, r.Hold)
		if err := s.db.StoreBackup(ctx, h, prefix, s.capacity, s.now); err != nil {
			return nil, err
		}
	}
	return digest[:], nil
}
