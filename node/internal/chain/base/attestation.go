package base

import "encoding/hex"

const attestationType = "Attestation(bytes32 id,uint8 slot,uint32 hour,address provider,bytes32 evidence)"

// AttestationDigest binds a single observed slot-hour to the local escrow.
// The caller must check the release, assignment and observation independently.
func AttestationDigest(escrow, order string, slot int, hour uint32, provider, evidence string) ([]byte, error) {
	if !pin(escrow, 20) || !pin(order, 32) || slot < 0 || slot >= 3 || hour >= maxHours || !pin(provider, 20) || provider == escrow || !pin(evidence, 32) {
		return nil, ErrCall
	}
	cfg := Config{Escrow: escrow}
	digest := cfg.digest(escrow, typeHash(attestationType), order[2:], uintWord(uint64(slot)), uintWord(uint64(hour)), addressWord(provider), evidence[2:])
	return hex.DecodeString(digest[2:])
}
