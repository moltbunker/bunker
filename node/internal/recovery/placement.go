package recovery

import (
	"crypto/sha256"
	"encoding/binary"
	"math"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

func (o Object) MarshalBinary() ([]byte, error) {
	if len(o.Signature) < 1 || len(o.Signature) > MaxSignature || len(o.Ciphertext) < 41 || len(o.Ciphertext) > MaxCiphertext {
		return nil, ErrCheckpoint
	}
	raw := make([]byte, 4, 4+len(o.Signature)+len(o.Ciphertext))
	binary.BigEndian.PutUint32(raw, uint32(len(o.Signature)))
	raw = append(raw, o.Signature...)
	return append(raw, o.Ciphertext...), nil
}

func (p Placement) Payload() ([]byte, error) {
	if p.Domain != PlacementDomain || p.Version != 1 || !records.ValidNetwork(p.Network) ||
		p.Revision == 0 || p.Revision > math.MaxInt64 || p.Size < 46 || p.Size > MaxObject ||
		p.Starts <= 0 || p.Ends <= p.Starts || p.Ends-p.Starts > 28800 || p.LeaseB == p.LeaseC {
		return nil, ErrPlacement
	}
	roles := map[policy.Key]bool{}
	for _, id := range []policy.Key{p.Owner, p.Requester, p.ProviderB, p.ProviderC} {
		if roles[id] || !records.ValidIssuer(id[:]) {
			return nil, ErrPlacement
		}
		roles[id] = true
	}
	for _, d := range []policy.Digest{p.LeaseB, p.LeaseC, p.Stream, p.Checkpoint, p.Digest} {
		if d == (policy.Digest{}) {
			return nil, ErrPlacement
		}
	}
	return records.Canonical(p)
}

// Accept requires an independent pin for the complete placement including
// the two exact peers and lease IDs. The packet never supplies its own pin.
func (p Placement) Accept(approval []byte, now int64) (Agreement, error) {
	if len(approval) == 0 || len(approval) > 1152 || now < p.Starts || now >= p.Ends {
		return Agreement{}, ErrPlacement
	}
	raw, err := p.Payload()
	if err != nil || records.Verify(approval, p.Owner[:], raw) != nil {
		return Agreement{}, ErrPlacement
	}
	return Agreement{p, sha256.Sum256(raw)}, nil
}

func (a Agreement) Placement() Placement  { return a.placement }
func (a Agreement) Digest() policy.Digest { return a.digest }
func (a Agreement) Active(now int64) bool {
	return a.digest != (policy.Digest{}) && a.placement.Starts <= now && now < a.placement.Ends
}
func (a Agreement) Hold(slot uint8) (Hold, error) {
	if a.digest == (policy.Digest{}) || (slot != 2 && slot != 3) {
		return Hold{}, ErrPlacement
	}
	return Hold{a, slot}, nil
}

func (h Hold) Slot() uint8          { return h.slot }
func (h Hold) Agreement() Agreement { return h.agreement }
func (h Hold) Provider() policy.Key {
	switch h.slot {
	case 2:
		return h.agreement.placement.ProviderB
	case 3:
		return h.agreement.placement.ProviderC
	}
	return policy.Key{}
}
func (h Hold) Lease() policy.Digest {
	switch h.slot {
	case 2:
		return h.agreement.placement.LeaseB
	case 3:
		return h.agreement.placement.LeaseC
	}
	return policy.Digest{}
}

func (h Hold) ID() policy.Digest {
	if h.slot != 2 && h.slot != 3 {
		return policy.Digest{}
	}
	raw := append([]byte("bunker/backup-hold/v1\x00"), h.agreement.digest[:]...)
	return sha256.Sum256(append(raw, h.slot))
}

// Object returns views into raw after checking the whole opaque object.
// Only Open verifies and decrypts it on a trusted recipient device.
func (a Agreement) Object(raw []byte) (Object, error) {
	p := a.placement
	if a.digest == (policy.Digest{}) || len(raw) < 46 || len(raw) > MaxObject || uint64(len(raw)) != p.Size || sha256.Sum256(raw) != p.Digest {
		return Object{}, ErrPlacement
	}
	n := binary.BigEndian.Uint32(raw[:4])
	if n == 0 || n > MaxSignature || int(n)+4 > len(raw)-41 || len(raw)-int(n)-4 > MaxCiphertext {
		return Object{}, ErrPlacement
	}
	obj := Object{Signature: raw[4 : 4+n : 4+n], Ciphertext: raw[4+n:]}
	if sha256.Sum256(obj.Signature) != p.Checkpoint {
		return Object{}, ErrPlacement
	}
	return obj, nil
}
