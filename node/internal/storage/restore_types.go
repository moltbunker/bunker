package storage

import (
	"context"
	"sync/atomic"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/storage/statedb"
)

type RestoreSource func(context.Context, policy.Anchor, RestoreHead) ([]recovery.Link, error)

// RestoreHead is the independent, last accepted signed checkpoint. Never
// derive it from a peer, a restored database or the last object returned.
type RestoreHead struct {
	Stream   policy.Digest
	Revision uint64
	Envelope policy.Digest
	// Local contains the independent event receipts of every durable
	// local commit after Revision, ordered from Revision+1. No gaps.
	Local []policy.Digest
}

type restoredPin struct{ envelope, event policy.Digest }

// Only the final successful transaction publishes these immutable bindings.
// A cold process must re-establish them from an independent head.
type recoveredHistory struct {
	pins    []restoredPin
	through int64
	anchor  policy.Anchor
}

func (s *Store) historyFor(stream policy.Digest) *atomic.Pointer[recoveredHistory] {
	state, _ := s.writerHistory.LoadOrStore(stream, new(atomic.Pointer[recoveredHistory]))
	return state.(*atomic.Pointer[recoveredHistory])
}

var restoring = &recoveredHistory{}
var suspended = &recoveredHistory{}

func (h *recoveredHistory) paused() bool { return h != nil && len(h.pins) == 0 }
func (h *recoveredHistory) at(revision int64) (restoredPin, bool) {
	if h == nil || revision < 1 || revision > int64(len(h.pins)) {
		return restoredPin{}, false
	}
	return h.pins[revision-1], true
}

// Bind re-encrypted fields to the original event and accepted signature.
// The original receipt covers the old randomized ciphertext and cannot
// be reconstructed merely by encrypting the same plaintext again.
func (w *Writer) journalAD(row statedb.OwnerEvent, kind string, i int) policy.Digest {
	ad := associated(row, kind, i)
	if p, ok := w.history.Load().at(row.Revision); ok {
		return ownerDigest("restored-box", ad[:], p.envelope[:], p.event[:])
	}
	return ad
}

func (w *Writer) eventIdentity(row statedb.OwnerEvent, commands []statedb.OwnerOutbox) policy.Digest {
	if p, ok := w.history.Load().at(row.Revision); ok {
		return p.event
	}
	return committedEvent(row, commands)
}
