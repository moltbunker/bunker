//go:build darwin || linux

package peer

import (
	"bytes"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/recovery"
)

// SignBackup is restricted to the locally accepted peer's copy of an
// owner-approved encrypted object. The service supplies a durable readback.
func (id *Identity) SignBackup(hold recovery.Hold, challenge policy.Digest, readback []byte, issued int64) ([]byte, error) {
	pub := hold.Provider()
	if id == nil || !bytes.Equal(id.Public(), pub[:]) {
		return nil, recovery.ErrPlacement
	}
	payload, err := hold.ReceiptPayload(challenge, readback, issued)
	if err != nil {
		return nil, err
	}
	s := id.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.private == nil {
		return nil, recovery.ErrPlacement
	}
	signed, err := records.Seal(s.private, payload)
	if err != nil || len(signed) > recovery.MaxReceipt {
		return nil, recovery.ErrPlacement
	}
	return signed, nil
}
