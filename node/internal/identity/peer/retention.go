//go:build darwin || linux

package peer

import (
	"bytes"
	"encoding/hex"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/runtime/paper"
)

func referenceRetentionDigest() [32]byte {
	raw, err := hex.DecodeString(paper.ComponentSHA256)
	if err != nil || len(raw) != 32 {
		return [32]byte{}
	}
	return [32]byte(raw)
}

func (p Probe) retentionPayloadFor(component [32]byte, size uint32, now time.Time, maxAge time.Duration) ([]byte, error) {
	s := p.Slot
	if s.Requester == s.Provider || (s.Slot != 2 && s.Slot != 3) || s.StorageBytes < RetentionComponentSize ||
		!paper.QualifiedComponent(component, size) {
		return nil, ErrRetention
	}
	fields, ok := p.fields(retentionDomain, now, maxAge)
	if !ok {
		return nil, ErrRetention
	}
	return records.Canonical(retentionRecord{
		probeFields: fields, Component: component, Size: uint64(size), RetainedUntilMS: s.EndsMS,
	})
}

// SignRetention acknowledges a remote public copy of the reference component.
// The caller must recheck the committed bytes, release and live lease first.
// This signature does not establish worker readiness or permit activation.
func (id *Identity) SignRetention(p Probe, now time.Time) ([]byte, error) {
	return id.SignRetentionFor(p, referenceRetentionDigest(), RetentionComponentSize, now)
}

// SignRetentionFor binds a copy to the exact component checked by the
// provider. The storage reservation floor remains common to both builds.
func (id *Identity) SignRetentionFor(p Probe, component [32]byte, size uint32, now time.Time) ([]byte, error) {
	if !bytes.Equal(id.Public(), p.Slot.Provider[:]) {
		return nil, ErrRetention
	}
	payload, err := p.retentionPayloadFor(component, size, now, probeSignAge)
	if err != nil {
		return nil, err
	}
	s := id.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.private == nil {
		return nil, ErrRetention
	}
	raw, err := records.Seal(s.private, payload)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxRetentionBytes {
		return nil, ErrRetention
	}
	return raw, nil
}

// VerifyRetention authenticates a fresh provider claim against a locally
// pinned probe. The caller consumes the challenge once. The signature cannot
// prove continued storage, independence of operators or execution.
func VerifyRetention(p Probe, raw []byte, now time.Time) error {
	return VerifyRetentionFor(p, raw, referenceRetentionDigest(), RetentionComponentSize, now)
}

// VerifyRetentionFor takes the digest and size from the independently
// verified release. The provider cannot choose either value.
func VerifyRetentionFor(p Probe, raw []byte, component [32]byte, size uint32, now time.Time) error {
	if len(raw) == 0 || len(raw) > MaxRetentionBytes {
		return ErrRetention
	}
	expected, err := p.retentionPayloadFor(component, size, now, probeTTL)
	if err != nil || records.Verify(raw, p.Slot.Provider[:], expected) != nil {
		return ErrRetention
	}
	return nil
}
