//go:build darwin || linux

package mailbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"slices"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage"
)

// Stored records a checked storage claim for the selected provider. No
// revision, processing claim or authority to discard a submission follows.
type Stored struct {
	Provider         policy.Key
	Token, Challenge [32]byte
	Response         bool
	Signature        []byte
}

func (e *endpoint) exchange(ctx context.Context, h *p2p.Host, remote p2p.Contact, action p2p.MailboxAction) ([]byte, p2p.MailboxRequest, error) {
	slot := e.channel.Slot
	req := p2p.MailboxRequest{Slot: slot.Token, Action: action}
	rand.Read(req.Challenge[:])
	caller := slot.Uploader
	if action == p2p.MailboxRead || action == p2p.MailboxConfirm {
		caller = slot.Collector
	}
	remote = p2p.Contact{PublicKey: bytes.Clone(remote.PublicKey), Addrs: slices.Clone(remote.Addrs)}
	if h == nil || h.NetworkID() != slot.Network || !bytes.Equal(h.Contact().PublicKey, caller[:]) ||
		!slot.provider(remote.PublicKey) || p2p.ValidateContact(remote) != nil {
		return nil, req, ErrDenied
	}
	until := slot.Ends
	if action == p2p.MailboxPut || action == p2p.MailboxConfirm {
		kind := storage.MailboxOutbound
		if action == p2p.MailboxConfirm {
			kind = storage.MailboxConfirmation
		}
		raw, err := e.db.ReadMailbox(ctx, kind, slot.Token)
		if err != nil {
			return nil, req, err
		}
		saved, err := e.readSaved(raw, action == p2p.MailboxConfirm)
		if err != nil {
			return nil, req, err
		}
		req.Data = saved.Wire
		if action == p2p.MailboxPut {
			until = saved.Message.Expires
		}
	}
	check := func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if now, err := e.clock.active(slot); err != nil || now >= until {
			return ErrInactive
		}
		return nil
	}
	res, err := h.ExchangeMailbox(ctx, remote, req, check)
	if err != nil {
		return nil, req, err
	}
	if len(req.Data) > 0 && slot.readback(remote.PublicKey, req).Verify(req.Data, res) != nil {
		return nil, req, ErrEnvelope
	}
	return res, req, check(ctx)
}

func (e *endpoint) deliver(ctx context.Context, h *p2p.Host, remote p2p.Contact, action p2p.MailboxAction) (Stored, error) {
	remote.PublicKey = bytes.Clone(remote.PublicKey)
	raw, req, err := e.exchange(ctx, h, remote, action)
	if err != nil {
		return Stored{}, err
	}
	return Stored{Provider: policy.Key(remote.PublicKey), Token: req.Slot, Challenge: req.Challenge, Response: action == p2p.MailboxConfirm, Signature: raw}, nil
}

func (s *Sender) Store(ctx context.Context, h *p2p.Host, remote p2p.Contact) (Stored, error) {
	return s.local.deliver(ctx, h, remote, p2p.MailboxPut)
}

func (o *Owner) Collect(ctx context.Context, h *p2p.Host, remote p2p.Contact, grants []policy.SignedGrant) (uint64, error) {
	wire, _, err := o.local.exchange(ctx, h, remote, p2p.MailboxRead)
	if err != nil {
		return 0, err
	}
	return o.Process(ctx, wire, grants)
}

func (o *Owner) ReturnReceipt(ctx context.Context, h *p2p.Host, remote p2p.Contact) (Stored, error) {
	return o.local.deliver(ctx, h, remote, p2p.MailboxConfirm)
}

func (s *Sender) FetchReceipt(ctx context.Context, h *p2p.Host, remote p2p.Contact) (Confirmation, error) {
	wire, _, err := s.local.exchange(ctx, h, remote, p2p.MailboxReceipt)
	if err != nil {
		return Confirmation{}, err
	}
	return s.Confirm(ctx, wire)
}
