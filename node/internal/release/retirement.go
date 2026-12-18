package release

import (
	"math"

	"bunker.local/node/internal/records"
)

// MaxRetirement bounds the complete signed retirement record.
const MaxRetirement = 256

// VerifyRetirement authenticates a permanent decision for the exact release.
// Always obtain p independently. The operator must also check that the local
// release is current, has no activation and owns the affected reservation.
func VerifyRetirement(p Pin, signed []byte) error {
	if p.Network != "research" || !records.ValidIssuer(p.Owner[:]) || p.Agent == [32]byte{} ||
		p.Generation == 0 || p.Generation > math.MaxInt64 || p.Digest == [32]byte{} ||
		len(signed) == 0 || len(signed) > MaxRetirement {
		return ErrInvalid
	}
	raw, err := records.Canonical(map[uint64]any{1: "bunker/retire-release", 2: uint64(1), 3: p.Network, 4: p.Owner, 5: p.Agent, 6: p.Generation, 7: p.Digest})
	if err != nil || records.Verify(signed, p.Owner[:], raw) != nil {
		return ErrInvalid
	}
	return nil
}
