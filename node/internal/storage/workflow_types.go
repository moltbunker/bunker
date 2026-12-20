package storage

import (
	"crypto/cipher"
	"errors"

	"bunker.local/node/internal/policy"
	"golang.org/x/crypto/chacha20poly1305"
)

var (
	ErrWorkflowMissing  = errors.New("workflow operation unavailable")
	ErrWorkflowConflict = errors.New("workflow operation conflicts with journal")
	ErrWorkflowFull     = errors.New("workflow journal capacity reached")
)

// Capacity includes terminal events. Evicting a receipt would make it
// possible to submit the same ID again after restart or policy rotation.
const workflowSlots = 256

// Indices 1..4 are persisted in migration 22. Terminal slot 4 after a
// dispatch claim holds a receipt. Without that claim it seals cancellation.
var workflowPhases = [...]string{"", "pending_approval", "queued", "uncertain", "completed"}

type WorkflowJournal struct {
	store *Store
	scope policy.Digest
	box   cipher.AEAD
}

func (WorkflowJournal) String() string     { return "[private workflow journal]" }
func (j WorkflowJournal) GoString() string { return j.String() }

// WorkflowEntry is the authenticated projection of all events for one ID.
// It contains private application data. Never print it in diagnostics.
type WorkflowEntry struct {
	Phase                    string
	Request, Approval, Reply []byte
}

func (WorkflowEntry) String() string     { return "[private workflow entry]" }
func (e WorkflowEntry) GoString() string { return e.String() }

// Each event carries only newly admitted data. The uncertain claim carries
// no new bytes but has its own nonce and authenticated place in the chain.
type workflowData struct {
	_                        struct{} `cbor:",toarray"`
	Request, Approval, Reply []byte
}

type workflowHistory struct {
	entry WorkflowEntry
	tail  policy.Digest
	head  []byte
}

// Workflows takes an independent operator key. It is never written to SQLite.
func (s *Store) Workflows(scope policy.Digest, key [32]byte) (*WorkflowJournal, error) {
	if s == nil || s.db == nil || scope == (policy.Digest{}) || key == ([32]byte{}) {
		return nil, ErrState
	}
	box, err := chacha20poly1305.NewX(key[:])
	clear(key[:])
	if err != nil {
		return nil, ErrState
	}
	return &WorkflowJournal{store: s, scope: scope, box: box}, nil
}
