package storage

import "errors"

// MailboxKind separates the sender, relay and owner copies of a message.
// The first four values are persisted in migration 21.
type MailboxKind uint8

const (
	MailboxOutbound     MailboxKind = iota + 1 // sender's retained submission
	MailboxRelay                               // relay's stored submission
	MailboxResponse                            // relay's stored response
	MailboxConfirmation                        // owner's stable outgoing confirmation
	MailboxConfirmed                           // sender's verified confirmation, read only
)

var (
	ErrMailboxConflict = errors.New("mailbox slot already bound to different data")
	ErrMailboxMissing  = errors.New("mailbox item unavailable")
	ErrMailboxFull     = errors.New("mailbox capacity reached")
	ErrMailboxInvalid  = errors.New("invalid mailbox record")
)

// Separate quotas reserve space for responses even when submissions fill
// their allowance. At most 18 MiB of opaque data can be retained per profile.
const mailboxSlots = 256

func (k MailboxKind) accepts(data []byte) bool {
	if len(data) < 64 {
		return false
	}
	switch k {
	case MailboxOutbound, MailboxRelay:
		return len(data) <= 32768
	case MailboxResponse, MailboxConfirmation, MailboxConfirmed:
		return len(data) <= 4096
	}
	return false
}
