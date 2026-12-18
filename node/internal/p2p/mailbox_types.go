//go:build darwin || linux

package p2p

import (
	"context"

	peeridentity "bunker.local/node/internal/identity/peer"
)

type MailboxAction uint8

const (
	MailboxPut MailboxAction = iota + 1
	MailboxRead
	MailboxConfirm
	MailboxReceipt
)

const (
	mailboxMinBox          = 64
	mailboxMaxSubmission   = 32768
	mailboxMaxConfirmation = 4096
	mailboxMaxAck          = 2048
)

// MailboxService authorizes the authenticated peer for a single action
// and slot. The transport carries only opaque boxes and storage receipts.
type MailboxService interface {
	MatchesMailbox(string, *peeridentity.Identity) bool
	ExchangeMailbox(context.Context, []byte, MailboxRequest) ([]byte, error)
}

type MailboxRequest struct {
	Action          MailboxAction
	Slot, Challenge [32]byte
	Data            []byte
}

func (r MailboxRequest) Valid() bool {
	if r.Slot == ([32]byte{}) || r.Challenge == ([32]byte{}) {
		return false
	}
	switch r.Action {
	case MailboxPut:
		return len(r.Data) >= mailboxMinBox && len(r.Data) <= mailboxMaxSubmission
	case MailboxConfirm:
		return len(r.Data) >= mailboxMinBox && len(r.Data) <= mailboxMaxConfirmation
	case MailboxRead, MailboxReceipt:
		return len(r.Data) == 0
	}
	return false
}

func (r MailboxRequest) replyValid(n int) bool {
	switch r.Action {
	case MailboxPut, MailboxConfirm:
		return n > 0 && n <= mailboxMaxAck
	case MailboxRead:
		return n >= mailboxMinBox && n <= mailboxMaxSubmission
	case MailboxReceipt:
		return n >= mailboxMinBox && n <= mailboxMaxConfirmation
	}
	return false
}
