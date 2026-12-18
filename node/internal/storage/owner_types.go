package storage

import (
	"context"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync/atomic"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage/statedb"
)

var (
	ErrEventConflict = errors.New("changed input for a committed inbox ID")
	ErrWriterStale   = errors.New("owner state requires reconciliation")
	ErrDecision      = errors.New("unauthorized owner decision")
	ErrContended     = errors.New("owner retry limit reached")
)

// OwnerProgram is an independently authorized local profile. Only public
// transitions and a single named pending-send binding are enabled so far.
// These do not confer permission to dispatch an effect.
type OwnerProgram struct {
	Agent, Release, Schema  policy.Digest
	StateBytes, MaxCommands uint32
	SendBinding             string
}

// Sender must come from an independently authenticated channel. A signed
// capability alone does not establish possession of its subject key.
type OwnerMessage struct {
	Sender  policy.Key
	ID      string
	Payload []byte
	Grants  []policy.SignedGrant
}

type OwnerInvocation struct {
	Limits            policy.Limits
	Program           OwnerProgram
	Revision          uint64
	Snapshot, Payload []byte
	ID                string
	Sender            policy.Key
}

type OwnerChange struct {
	NextState, Reply []byte // nil means absent, non-nil empty means present.
	Sends            []OwnerSend
}

type OwnerSend struct {
	Binding string
	Payload []byte
}
type Receipt struct {
	Revision uint64
	// Event pins this exact local commit for a later backup. Retain the
	// first receipt independently. A replay cannot establish freshness.
	Event    policy.Digest
	Reply    []byte
	Commands []policy.Digest
	Replayed bool
}

// Exclude mutable delivery state. All application fields, including the
// distinction between a missing and an empty reply, are bound by their boxes.
func committedEvent(row statedb.OwnerEvent, commands []statedb.OwnerOutbox) policy.Digest {
	metadata := associated(row, "commit", 0)
	fields := [][]byte{metadata[:], row.InputBox, row.StateBox, row.ReplyBox}
	for _, cmd := range commands {
		fields = append(fields, number(uint64(cmd.Ordinal)), cmd.OperationID, cmd.CommandBox)
	}
	return ownerDigest("event", fields...)
}

// This callback is the trusted local adapter to the supervised worker.
// It may run more than once. Its only output is a proposed change.
type OwnerHandler func(context.Context, OwnerInvocation) (OwnerChange, error)

type Writer struct {
	store     *Store
	evaluator *policy.Evaluator
	anchor    policy.Anchor
	program   OwnerProgram
	scope     policy.Scope
	box       cipher.AEAD
	run       OwnerHandler
	limits    policy.Limits
	history   *atomic.Pointer[recoveredHistory]
}

func number(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
func ownerDigest(domain string, fields ...[]byte) (d policy.Digest) {
	h := sha256.New()
	h.Write([]byte("bunker/owner/v1/" + domain + "\x00"))
	for _, f := range fields {
		h.Write(number(uint64(len(f))))
		h.Write(f)
	}
	copy(d[:], h.Sum(nil))
	return
}

// The signed scope pins the stream independently of any current release.
// Neither a new program nor a different sender can erase its inbox history.
func (p OwnerProgram) Scope(network string, owner, recipient policy.Key) policy.Scope {
	stream := ownerDigest("stream", []byte(network), owner[:], recipient[:], p.Agent[:])
	resource := ownerDigest("program", p.Agent[:], p.Release[:], p.Schema[:], number(uint64(p.StateBytes)), number(uint64(p.MaxCommands)), []byte(p.SendBinding))
	return policy.Scope{Binding: "owner-event", Operation: policy.Transition, Class: policy.Public, Resource: resource, Destination: stream}
}
