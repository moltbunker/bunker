//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/sha256"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
)

func (p Probe) fields(domain string, now time.Time, maxAge time.Duration) (probeFields, bool) {
	s := p.Slot
	if !s.Valid() || s.Limits != (manifest.Limits{
		InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20,
		FuelPerEvent: 10_000_000, WallMS: 1000, ParallelEvents: 2,
	}) || p.Receipt == [32]byte{} || p.Endpoint == [32]byte{} || p.Challenge == [32]byte{} ||
		p.IssuedMS < s.StartsMS || p.IssuedMS >= s.EndsMS {
		return probeFields{}, false
	}
	// Compare instants before doing arithmetic. now.UnixMilli can wrap for
	// dates outside the wire range. The valid slot spans at most one day.
	issued := time.UnixMilli(p.IssuedMS)
	if now.Before(issued) || !now.Before(time.UnixMilli(s.EndsMS)) || now.Sub(issued) >= maxAge {
		return probeFields{}, false
	}
	slot, err := records.Canonical(s)
	if err != nil {
		return probeFields{}, false
	}
	// Cap the increment before adding it, even for an end at MaxInt64.
	expires := p.IssuedMS + min(s.EndsMS-p.IssuedMS, probeTTL.Milliseconds())
	return probeFields{
		Domain: domain, Major: 1, SlotHash: sha256.Sum256(slot),
		Receipt: p.Receipt, Endpoint: p.Endpoint, Challenge: p.Challenge,
		Requester: s.Requester, Provider: s.Provider, Release: s.Release,
		IssuedMS: p.IssuedMS, ExpiresMS: expires,
	}, true
}

func (p Probe) readinessPayload(now time.Time, maxAge time.Duration) ([]byte, error) {
	fields, ok := p.fields(readinessDomain, now, maxAge)
	if !ok {
		return nil, ErrReadiness
	}
	return records.Canonical(readinessRecord{probeFields: fields, Reply: []byte(readinessReply)})
}

// SignReadiness attests only to the reference search answer for this
// candidate. The caller must authorize the probe and check the live lease
// and release before invoking the worker. This grants no serving rights.
func (id *Identity) SignReadiness(p Probe, reply []byte, now time.Time) ([]byte, error) {
	if len(reply) != len(readinessReply) || string(reply) != readinessReply || !bytes.Equal(id.Public(), p.Slot.Provider[:]) {
		return nil, ErrReadiness
	}
	payload, err := p.readinessPayload(now, probeSignAge)
	if err != nil {
		return nil, err
	}
	s := id.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.private == nil {
		return nil, ErrReadiness
	}
	raw, err := records.Seal(s.private, payload)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxReadinessBytes {
		return nil, ErrReadiness
	}
	return raw, nil
}

// VerifyReadiness reconstructs every signed field from the caller's pins.
// The caller must consume the challenge once and check current lease and
// release authority. A dishonest provider can sign the known answer without
// running the guest, and a response cannot promise future availability.
func VerifyReadiness(p Probe, raw []byte, now time.Time) ([]byte, error) {
	if len(raw) == 0 || len(raw) > MaxReadinessBytes {
		return nil, ErrReadiness
	}
	expected, err := p.readinessPayload(now, probeTTL)
	if err != nil {
		return nil, err
	}
	if records.Verify(raw, p.Slot.Provider[:], expected) != nil {
		return nil, ErrReadiness
	}
	return []byte(readinessReply), nil
}
