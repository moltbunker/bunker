package mailbox

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"errors"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

// NewOwner requires a trusted local authority, an enrolled signing handle
// and the private recipient box. None is given to a provider or worker.
func NewOwner(c Channel, db *storage.Store, signer crypto.Signer, box *ecdh.PrivateKey, source policy.Clock,
	evaluator *policy.Evaluator, limits policy.Limits, journalKey [32]byte) (*Owner, error) {
	defer clear(journalKey[:])
	e, err := newEndpoint(c, db, signer, box, source, true)
	if err != nil || evaluator == nil {
		return nil, ErrDenied
	}
	a := evaluator.Anchor()
	if a.Network != c.Slot.Network || a.Owner != c.Owner || a.Audience != c.Recipient {
		return nil, ErrDenied
	}
	p := storage.InboxProgram{Agent: c.Agent, RecipientBox: c.RecipientBox}
	w, err := db.NewPrivateInbox(evaluator, p, limits, journalKey)
	if err != nil {
		return nil, err
	}
	return &Owner{local: e, writer: w}, nil
}

// Process confirms only a committed authenticated input. A crash between
// the two durable writes reuses the event revision on the next delivery.
func (o *Owner) Process(ctx context.Context, data []byte, grants []policy.SignedGrant) (uint64, error) {
	r, err := o.ProcessReceipt(ctx, data, grants)
	return r.Revision, err
}

// ProcessReceipt also exposes the original event pin to the trusted
// backup controller. It never sends that local journal digest to relays.
func (o *Owner) ProcessReceipt(ctx context.Context, data []byte, grants []policy.SignedGrant) (storage.Receipt, error) {
	if err := ctx.Err(); err != nil {
		return storage.Receipt{}, err
	}
	e := o.local
	s, err := e.request(data)
	if err != nil {
		return storage.Receipt{}, err
	}
	defer clear(s.Body)
	m := s.Message
	if now, err := e.clock.active(m.Channel.Slot); err != nil || now >= m.Expires {
		return storage.Receipt{}, ErrInactive
	}
	// Commit the entire authenticated tuple. Changing even the recipient
	// key or expiry for an existing sender and ID is an input conflict.
	input, err := records.Canonical(s)
	if err != nil {
		return storage.Receipt{}, ErrEnvelope
	}
	defer clear(input)
	committed, err := o.writer.CommitAuthenticated(ctx, storage.OwnerMessage{
		Sender: m.Channel.Sender, ID: m.ID, Payload: input, Grants: grants,
	}, m.Channel.Slot.Token, m.Expires)
	if err != nil {
		return storage.Receipt{}, err
	}
	if err := o.retainConfirmation(ctx, m, committed.Revision); err != nil {
		return storage.Receipt{}, err
	}
	return committed, nil
}

func (o *Owner) retainConfirmation(ctx context.Context, m message, revision uint64) error {
	e := o.local
	slot := e.channel.Slot.Token
	check := func() error {
		raw, err := e.db.ReadMailbox(ctx, storage.MailboxConfirmation, slot)
		if err != nil {
			return err
		}
		r, err := e.readSaved(raw, true)
		if err != nil || r.Message != m || r.Revision != revision {
			return ErrEnvelope
		}
		return nil
	}
	if err := check(); !errors.Is(err, storage.ErrMailboxMissing) {
		return err
	}
	wire, err := e.seal(confirmDomain, m.Channel.ReturnBox, confirmation{confirmDomain, 1, m, revision})
	if err != nil {
		return err
	}
	raw, err := e.seal(responseDomain, m.Channel.RecipientBox, saved{responseDomain, 1, m, revision, wire})
	if err != nil {
		return err
	}
	err = e.db.PutMailbox(ctx, storage.MailboxConfirmation, slot, raw)
	if errors.Is(err, storage.ErrMailboxConflict) {
		return check()
	}
	return err
}
