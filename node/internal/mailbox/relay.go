//go:build darwin || linux

package mailbox

import (
	"bytes"
	"context"
	"crypto/sha256"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

// Relay accepts only previously provisioned slots. No wire message can
// choose the authorized writer, reader, lifetime or quota.
type Relay struct {
	id      *peer.Identity
	db      *storage.Store
	network string
	slots   map[[32]byte]Slot
	clock   *clock
}

// StorageKey separates administrative grants even if an operator reuses
// a token with a different endpoint, network or expiry on a later boot.
func (s Slot) StorageKey() [32]byte {
	if !s.valid() {
		return [32]byte{}
	}
	raw, err := records.Canonical(map[uint64]any{1: "bunker/inbox/slot", 2: 1, 3: s})
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(raw)
}

func (s Slot) provider(key []byte) bool {
	return bytes.Equal(s.Providers[0][:], key) || bytes.Equal(s.Providers[1][:], key)
}

func NewRelay(db *storage.Store, id *peer.Identity, source policy.Clock, slots ...Slot) (*Relay, error) {
	if db == nil || source == nil || len(slots) == 0 || len(slots) > 256 {
		return nil, ErrDenied
	}
	server := &Relay{id: id, db: db, network: slots[0].Network, slots: make(map[[32]byte]Slot), clock: &clock{source: source}}
	for _, s := range slots {
		if !s.valid() || s.Network != server.network || !s.provider(id.Public()) {
			return nil, ErrDenied
		}
		if _, duplicate := server.slots[s.Token]; duplicate {
			return nil, ErrDenied
		}
		server.slots[s.Token] = s
	}
	return server, nil
}

func (r *Relay) MatchesMailbox(network string, id *peer.Identity) bool {
	return r != nil && r.network == network && id == r.id && len(id.Public()) == 32
}

func (s Slot) readback(provider []byte, req p2p.MailboxRequest) peer.MailboxReadback {
	response := req.Action == p2p.MailboxConfirm
	writer := s.Uploader
	if response {
		writer = s.Collector
	}
	return peer.MailboxReadback{Network: s.Network, Provider: policy.Key(provider), Writer: writer, Grant: s.StorageKey(), Challenge: req.Challenge,
		Response: response, Ends: s.Ends}
}

func (r *Relay) ExchangeMailbox(ctx context.Context, remote []byte, req p2p.MailboxRequest) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, ok := r.slots[req.Slot]
	provider := r.id.Public()
	if !req.Valid() || !ok || !s.provider(provider) {
		return nil, ErrDenied
	}
	if _, err := r.clock.active(s); err != nil {
		return nil, err
	}
	expected := s.Uploader
	if req.Action == p2p.MailboxRead || req.Action == p2p.MailboxConfirm {
		expected = s.Collector
	}
	if !bytes.Equal(remote, expected[:]) {
		return nil, ErrDenied
	}
	key := s.StorageKey()
	kind := storage.MailboxRelay
	if req.Action == p2p.MailboxConfirm || req.Action == p2p.MailboxReceipt {
		kind = storage.MailboxResponse
	}
	if req.Action == p2p.MailboxConfirm {
		if _, err := r.db.ReadMailbox(ctx, storage.MailboxRelay, key); err != nil {
			return nil, err
		}
	}
	if len(req.Data) > 0 {
		if err := r.db.PutMailbox(ctx, kind, key, req.Data); err != nil {
			return nil, err
		}
	}
	data, err := r.db.ReadMailbox(ctx, kind, key)
	if err != nil {
		return nil, err
	}
	if _, err = r.clock.active(s); err != nil {
		return nil, err
	}
	if len(req.Data) > 0 {
		if !bytes.Equal(req.Data, data) {
			return nil, ErrEnvelope
		}
		return r.id.SignMailboxReadback(s.readback(provider, req), data)
	}
	return data, ctx.Err()
}
