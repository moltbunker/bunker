//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/sha256"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

// MailboxReadback names one opaque object on one invited provider. This
// COSE record is never accepted as a private processing confirmation.
type MailboxReadback struct {
	Network   string     `cbor:"1,keyasint"`
	Provider  policy.Key `cbor:"2,keyasint"`
	Writer    policy.Key `cbor:"3,keyasint"`
	Grant     [32]byte   `cbor:"4,keyasint"`
	Challenge [32]byte   `cbor:"5,keyasint"`
	Response  bool       `cbor:"6,keyasint"`
	Ends      int64      `cbor:"7,keyasint"`
}

func (r MailboxReadback) payload(data []byte) ([]byte, error) {
	if !records.ValidNetwork(r.Network) || r.Provider == r.Writer || !records.ValidIssuer(r.Provider[:]) || !records.ValidIssuer(r.Writer[:]) ||
		r.Challenge == ([32]byte{}) || r.Grant == ([32]byte{}) || r.Ends <= 0 || len(data) < 64 || len(data) > 32768 || r.Response && len(data) > 4096 {
		return nil, records.ErrAuthorization
	}
	h := sha256.New()
	h.Write([]byte("bunker/inbox/readback/v1\x00"))
	h.Write(r.Challenge[:])
	h.Write(data)
	return records.Canonical(map[uint64]any{1: "bunker/inbox/stored", 2: 1, 3: r, 4: h.Sum(nil)})
}

func (id *Identity) SignMailboxReadback(r MailboxReadback, data []byte) ([]byte, error) {
	if !bytes.Equal(id.Public(), r.Provider[:]) {
		return nil, records.ErrAuthorization
	}
	raw, err := r.payload(data)
	if err != nil {
		return nil, err
	}
	state := id.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.private == nil {
		return nil, records.ErrAuthorization
	}
	return records.Seal(state.private, raw)
}

func (r MailboxReadback) Verify(data, signature []byte) error {
	raw, err := r.payload(data)
	if err != nil || len(signature) > 2048 {
		return records.ErrAuthorization
	}
	return records.Verify(signature, r.Provider[:], raw)
}
