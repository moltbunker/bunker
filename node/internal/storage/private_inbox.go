package storage

import (
	"bytes"
	"context"

	"bunker.local/node/internal/policy"
)

// InboxProgram pins the local private handler independently from the public
// deployment. It cannot inherit public state, dispatch rights or a guest.
type InboxProgram struct {
	Agent        policy.Digest
	RecipientBox [32]byte
}

func (p InboxProgram) Program() OwnerProgram {
	return OwnerProgram{Agent: p.Agent, Release: ownerDigest("inbox-handler"), Schema: ownerDigest("inbox-schema"), StateBytes: 32 * mailboxSlots}
}

func (p InboxProgram) Scope(network string, owner, recipient policy.Key) policy.Scope {
	return policy.Scope{
		Binding: "owner-inbox", Operation: policy.Transition, Class: policy.OwnerPrivate,
		Resource:    ownerDigest("inbox-program", p.Agent[:], p.RecipientBox[:]),
		Destination: ownerDigest("inbox-stream", []byte(network), owner[:], recipient[:], p.Agent[:]),
	}
}

// PrivateInbox has no caller-supplied callback. The signed input is kept
// in the encrypted event journal. State records occupied return slots so
// two relays cannot commit different logical messages to a single slot.
type PrivateInbox struct{ writer *Writer }

func (s *Store) NewPrivateInbox(e *policy.Evaluator, p InboxProgram, limits policy.Limits, key [32]byte) (*PrivateInbox, error) {
	defer clear(key[:])
	if p.RecipientBox == ([32]byte{}) || limits.InputBytes == 0 {
		return nil, ErrDecision
	}
	local := p.Program()
	w, err := s.NewWriter(e, local, limits, key, acceptInbox)
	if err != nil {
		return nil, err
	}
	w.scope = p.Scope(w.anchor.Network, w.anchor.Owner, w.anchor.Audience)
	w.history = s.historyFor(w.scope.Destination)
	return &PrivateInbox{writer: w}, nil
}

func acceptInbox(ctx context.Context, i OwnerInvocation) (OwnerChange, error) {
	if len(i.Payload) <= 32 || i.Revision != uint64(len(i.Snapshot)/32) || len(i.Snapshot)%32 != 0 {
		return OwnerChange{}, ErrWriterStale
	}
	token := i.Payload[:32]
	for pos := 0; pos < len(i.Snapshot); pos += 32 {
		if bytes.Equal(i.Snapshot[pos:pos+32], token) {
			return OwnerChange{}, ErrMailboxConflict
		}
	}
	if i.Revision >= mailboxSlots {
		return OwnerChange{}, ErrMailboxFull
	}
	return OwnerChange{NextState: append(i.Snapshot, token...)}, ctx.Err()
}

// CommitAuthenticated receives a canonical sender-signed input from the
// trusted mailbox verifier, never from a transport stream or public handler.
func (i *PrivateInbox) CommitAuthenticated(ctx context.Context, msg OwnerMessage, slot [32]byte, expires int64) (Receipt, error) {
	if i == nil || i.writer == nil || i.writer.scope.Class != policy.OwnerPrivate || expires <= 0 || slot == ([32]byte{}) || len(msg.Payload) == 0 || len(msg.Payload) > 262144-32 {
		return Receipt{}, ErrDecision
	}
	msg.Payload = append(slot[:len(slot):len(slot)], msg.Payload...)
	defer clear(msg.Payload)
	return i.writer.apply(ctx, msg, expires)
}
