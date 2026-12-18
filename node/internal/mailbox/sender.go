package mailbox

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/sha256"
	"errors"
	"math"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage"
)

func NewSender(c Channel, db *storage.Store, signer crypto.Signer, box *ecdh.PrivateKey, source policy.Clock) (*Sender, error) {
	e, err := newEndpoint(c, db, signer, box, source, false)
	if err != nil {
		return nil, err
	}
	return &Sender{local: e}, nil
}

// Queue saves the exact resendable bytes before allowing any network IO.
// Repeating the same request after restart keeps the original HPKE randomness.
func (s *Sender) Queue(ctx context.Context, id string, expires int64, body []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e := s.local
	if len(body) == 0 || len(body) > MaxBody {
		return ErrEnvelope
	}
	body = bytes.Clone(body)
	defer clear(body)
	m := message{requestDomain, 1, e.channel, id, expires, sha256.Sum256(body)}
	if !m.valid(e.channel) {
		return ErrEnvelope
	}
	slot := m.Channel.Slot
	if now, err := e.clock.active(slot); err != nil || now >= expires {
		return ErrInactive
	}
	existing := func() error {
		data, err := e.db.ReadMailbox(ctx, storage.MailboxOutbound, slot.Token)
		if err != nil {
			return err
		}
		r, err := e.readSaved(data, false)
		if err != nil {
			return err
		}
		if r.Message != m {
			return storage.ErrMailboxConflict
		}
		return nil
	}
	if err := existing(); !errors.Is(err, storage.ErrMailboxMissing) {
		return err
	}
	wire, err := e.seal(requestDomain, e.channel.RecipientBox, submission{m, body})
	if err != nil {
		return err
	}
	raw, err := e.seal(queueDomain, e.channel.ReturnBox, saved{queueDomain, 1, m, 0, wire})
	if err != nil {
		return err
	}
	err = e.db.PutMailbox(ctx, storage.MailboxOutbound, slot.Token, raw)
	if errors.Is(err, storage.ErrMailboxConflict) {
		if retry := existing(); !errors.Is(retry, storage.ErrMailboxMissing) {
			return retry
		}
	}
	return err
}

func (s *Sender) verifyConfirmation(data []byte) (confirmation, error) {
	e := s.local
	c, err := open[confirmation](e, confirmDomain, e.channel.Owner, data)
	if err != nil || c.Domain != confirmDomain || c.Version != 1 || !c.Message.valid(e.channel) || c.Revision == 0 || c.Revision >= math.MaxInt64 {
		return confirmation{}, ErrEnvelope
	}
	return c, nil
}

func result(c confirmation) Confirmation {
	return Confirmation{c.Message.ID, c.Message.Digest, c.Revision}
}

// Confirm authenticates a candidate before replacing the retained copy.
// A storage acknowledgement, even one signed by both relays, is insufficient.
func (s *Sender) Confirm(ctx context.Context, data []byte) (Confirmation, error) {
	if err := ctx.Err(); err != nil {
		return Confirmation{}, err
	}
	if len(data) > 4096 {
		return Confirmation{}, ErrEnvelope
	}
	data = bytes.Clone(data)
	c, err := s.verifyConfirmation(data)
	if err != nil {
		return Confirmation{}, err
	}
	e := s.local
	slot := e.channel.Slot.Token
	raw, err := e.db.ReadMailbox(ctx, storage.MailboxOutbound, slot)
	if errors.Is(err, storage.ErrMailboxMissing) {
		// A prior call may have succeeded despite an interrupted response.
		previous, readErr := e.db.ReadMailbox(ctx, storage.MailboxConfirmed, slot)
		if readErr != nil {
			return Confirmation{}, readErr
		}
		old, readErr := s.verifyConfirmation(previous)
		if readErr != nil || c != old {
			return Confirmation{}, ErrEnvelope
		}
		return result(old), nil
	}
	if err != nil {
		return Confirmation{}, err
	}
	queued, err := e.readSaved(raw, false)
	if err != nil || queued.Message != c.Message {
		return Confirmation{}, ErrEnvelope
	}
	if err = e.db.ConfirmMailbox(ctx, slot, raw, data); err != nil {
		return Confirmation{}, err
	}
	return result(c), nil
}

// Confirmed verifies the retained proof again, including after a restart.
// Reading a historical confirmation cannot authorize a new submission.
func (s *Sender) Confirmed(ctx context.Context) (Confirmation, error) {
	e := s.local
	raw, err := e.db.ReadMailbox(ctx, storage.MailboxConfirmed, e.channel.Slot.Token)
	if err != nil {
		return Confirmation{}, err
	}
	c, err := s.verifyConfirmation(raw)
	if err != nil {
		return Confirmation{}, err
	}
	return result(c), nil
}
