//go:build darwin || linux

package discovery

import (
	"bytes"
	"crypto/ed25519"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
)

func (i Invitation) valid() bool {
	if !records.ValidNetwork(i.Network) || i.Generation == 0 || i.NotBeforeMS <= 0 ||
		i.ExpiresMS <= i.NotBeforeMS || i.ExpiresMS-i.NotBeforeMS > maxLifetime.Milliseconds() ||
		!records.ValidIssuer(i.Issuer[:]) || !records.ValidIssuer(i.Audience[:]) ||
		!records.ValidIssuer(i.Target[:]) || i.Target == i.Audience || i.Direct == nil {
		return false
	}
	if len(i.Direct) > 0 && p2p.ValidateContact(p2p.Contact{PublicKey: i.Target[:], Addrs: i.Direct}) != nil {
		return false
	}
	if i.Via == nil {
		return len(i.Direct) > 0
	}
	v := i.Via
	return v.Public != i.Target && v.Public != i.Audience && v.Ticket.ID != [32]byte{} &&
		v.Ticket.ExpiresMS >= i.ExpiresMS && v.Ticket.ExpiresMS-i.NotBeforeMS <= p2p.MaxProbeTTL.Milliseconds() &&
		p2p.ValidateContact(p2p.Contact{PublicKey: v.Public[:], Addrs: v.Addrs}) == nil
}

// Payload constructs deterministic bytes for an authorized invitation signer.
// The contact cache only uses the independently configured verification key.
func (i Invitation) Payload() ([]byte, error) {
	if !i.valid() {
		return nil, ErrInvitation
	}
	return records.Canonical(invitationRecord{invitationDomain, 1, i})
}

func New(network string, issuer, audience ed25519.PublicKey, now func() time.Time) (*Book, error) {
	if !records.ValidNetwork(network) || !records.ValidIssuer(issuer) || !records.ValidIssuer(audience) || now == nil {
		return nil, ErrInvitation
	}
	return &Book{network: network, issuer: [32]byte(issuer), audience: [32]byte(audience), now: now, entries: make(map[[32]byte]*entry)}, nil
}

func (b *Book) verify(raw []byte) (*entry, error) {
	if len(raw) == 0 || len(raw) > maxBytes {
		return nil, ErrInvitation
	}
	signed := bytes.Clone(raw)
	r, err := records.OpenTyped[invitationRecord](signed, b.issuer[:])
	i := r.Body
	if err != nil || r.Domain != invitationDomain || r.Major != 1 || i.Issuer != b.issuer ||
		i.Network != b.network || i.Audience != b.audience || !i.valid() {
		return nil, ErrInvitation
	}
	return &entry{invitation: i, signed: signed}, nil
}

func (i Invitation) live(now int64) bool {
	return now >= i.NotBeforeMS && now < i.ExpiresMS
}
