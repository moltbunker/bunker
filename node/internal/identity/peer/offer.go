//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/ed25519"
	"time"

	"bunker.local/node/internal/records"
)

// Valid checks the intersection of the stateless public plan profile and the
// actual worker limits. A worker reservation includes the process overhead.
func (t OfferTerms) Valid() bool {
	l := t.Limits
	return l.InputBytes > 0 && l.InputBytes <= 1<<20 && l.ReplyBytes > 0 && l.ReplyBytes <= 1<<20 &&
		l.StateBytes == 0 && l.EffectsPerEvent == 0 && l.WasmMemoryBytes > 0 && l.WasmMemoryBytes <= 64<<20 &&
		l.FuelPerEvent > 0 && l.FuelPerEvent <= 1_000_000_000 && l.WallMS > 0 && l.WallMS <= 30_000 &&
		l.ParallelEvents > 0 && l.ParallelEvents <= 64 &&
		t.WorkerMemoryBytes > l.WasmMemoryBytes && t.WorkerMemoryBytes <= 1<<40 &&
		t.RetentionSeconds > 0 && t.RetentionSeconds <= 86_400
}

func (o ResourceOffer) valid() bool {
	c := o.Capacity
	n := o.Terms.Limits.ParallelEvents
	return records.ValidNetwork(o.Network) && records.ValidIssuer(o.Provider[:]) && records.ValidIssuer(o.Requester[:]) &&
		o.Nonce != [32]byte{} && o.IssuedMS > 0 && o.ExpiresMS > o.IssuedMS && o.ExpiresMS-o.IssuedMS <= MaxOfferTTL.Milliseconds() &&
		o.Interface == "moltbunker:runtime/agent@0.1.0" && o.Role == "stateless" && o.Privacy == "public" &&
		o.ProviderClass == "interruptible" && o.ChargeMicrounits == 0 && o.Terms.Valid() &&
		c.MaxJobs >= n && c.MaxJobs <= 256 && c.MemoryBytes <= 1<<40 && c.MemoryBytes/uint64(n) >= o.Terms.WorkerMemoryBytes &&
		c.StorageBytes > 0 && c.StorageBytes <= 1<<50 && c.TrafficBytesPerSecond > 0 && c.TrafficBytesPerSecond <= 1<<40
}

// SignOffer seals only a bounded zero-price public resource hint. This key
// cannot authorize an agent, promise private execution or sign a release.
func (id *Identity) SignOffer(o ResourceOffer) ([]byte, error) {
	if !o.valid() || !bytes.Equal(id.Public(), o.Provider[:]) {
		return nil, ErrTransport
	}
	raw, err := records.Canonical(offerRecord{offerDomain, 1, o})
	if err != nil {
		return nil, err
	}
	s := id.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.private == nil {
		return nil, ErrTransport
	}
	return records.Seal(s.private, raw)
}

// VerifyOffer verifies independently pinned peer and audience keys and the
// original challenge. The supplied record never chooses its own trust anchor.
func VerifyOffer(raw []byte, network string, expected, requester ed25519.PublicKey, nonce [32]byte, now time.Time) (ResourceOffer, error) {
	var zero ResourceOffer
	if len(raw) == 0 || len(raw) > MaxOfferBytes || !records.ValidNetwork(network) {
		return zero, records.ErrEncoding
	}
	r, err := records.OpenTyped[offerRecord](raw, expected)
	if err != nil {
		return zero, err
	}
	o := r.Body
	if r.Domain != offerDomain || r.Major != 1 || !o.valid() || o.Network != network || o.Nonce != nonce ||
		!bytes.Equal(o.Provider[:], expected) || !bytes.Equal(o.Requester[:], requester) || now.UnixMilli() < o.IssuedMS {
		return zero, records.ErrAuthorization
	}
	if now.UnixMilli() >= o.ExpiresMS {
		return zero, records.ErrExpired
	}
	return o, nil
}
