package recovery

import (
	"crypto/sha256"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

// Bind a fresh challenge to all bytes, including the signed manifest.
// A claim attests to one observation. It cannot prove continued storage.
func (h Hold) ReceiptPayload(challenge policy.Digest, raw []byte, issued int64) ([]byte, error) {
	a := h.agreement
	p := a.placement
	if !a.Active(issued) || challenge == (policy.Digest{}) || h.ID() == (policy.Digest{}) {
		return nil, ErrPlacement
	}
	if _, err := a.Object(raw); err != nil {
		return nil, err
	}
	hash := sha256.New()
	hash.Write([]byte("bunker/backup-readback/v1\x00"))
	hash.Write(challenge[:])
	hash.Write(raw)
	return records.Canonical(receipt{
		Domain: "bunker/backup-retention", Version: 1, Network: p.Network, Placement: a.digest, Slot: h.slot,
		Provider: h.Provider(), Requester: p.Requester, Lease: h.Lease(), Checkpoint: p.Checkpoint, Object: p.Digest, Size: p.Size,
		Ends: p.Ends, Challenge: challenge, Readback: policy.Digest(hash.Sum(nil)), Issued: issued,
	})
}

func (h Hold) VerifyReceipt(challenge policy.Digest, raw, signed []byte, start, observed int64) error {
	if len(signed) == 0 || len(signed) > MaxReceipt || !h.agreement.Active(start) || !h.agreement.Active(observed) ||
		start > observed || observed-start > MaxClaimAge {
		return ErrPlacement
	}
	pub := h.Provider()
	claim, err := records.OpenTyped[receipt](signed, pub[:])
	if err != nil || claim.Issued < start || claim.Issued > observed {
		return ErrPlacement
	}
	expected, err := h.ReceiptPayload(challenge, raw, claim.Issued)
	if err != nil || records.Verify(signed, pub[:], expected) != nil {
		return ErrPlacement
	}
	return nil
}
