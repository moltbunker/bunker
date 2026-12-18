//go:build darwin || linux

package peer

import (
	"bytes"
	"time"

	"bunker.local/node/internal/records"
)

// InspectReadiness checks a relayed claim for display. Only VerifyReadiness
// binds a response to an independent local challenge and issue time.
func InspectReadiness(slot LeaseSlot, receipt, endpoint [32]byte, raw []byte, now time.Time) (ClaimTime, error) {
	if len(raw) == 0 || len(raw) > MaxReadinessBytes {
		return ClaimTime{}, ErrReadiness
	}
	r, err := records.OpenTyped[readinessRecord](raw, slot.Provider[:])
	if err != nil {
		return ClaimTime{}, ErrReadiness
	}
	p := Probe{Slot: slot, Receipt: receipt, Endpoint: endpoint, Challenge: r.Challenge, IssuedMS: r.IssuedMS}
	expected, err := p.readinessPayload(now, probeTTL)
	if err != nil || !sameClaim(r, expected) {
		return ClaimTime{}, ErrReadiness
	}
	return ClaimTime{r.Challenge, r.IssuedMS, r.ExpiresMS}, nil
}

// InspectRetention checks a relayed storage claim. As with InspectReadiness,
// its challenge and time originate in the response, never a local probe.
func InspectRetention(slot LeaseSlot, receipt, endpoint [32]byte, raw []byte, now time.Time) (ClaimTime, error) {
	return InspectRetentionFor(slot, receipt, endpoint, raw, referenceRetentionDigest(), RetentionComponentSize, now)
}

// InspectRetentionFor checks a relayed claim against a locally approved
// component. The challenge still comes from the response.
func InspectRetentionFor(slot LeaseSlot, receipt, endpoint [32]byte, raw []byte, component [32]byte, size uint32, now time.Time) (ClaimTime, error) {
	if len(raw) == 0 || len(raw) > MaxRetentionBytes {
		return ClaimTime{}, ErrRetention
	}
	r, err := records.OpenTyped[retentionRecord](raw, slot.Provider[:])
	if err != nil {
		return ClaimTime{}, ErrRetention
	}
	p := Probe{Slot: slot, Receipt: receipt, Endpoint: endpoint, Challenge: r.Challenge, IssuedMS: r.IssuedMS}
	expected, err := p.retentionPayloadFor(component, size, now, probeTTL)
	if err != nil || !sameClaim(r, expected) {
		return ClaimTime{}, ErrRetention
	}
	return ClaimTime{r.Challenge, r.IssuedMS, r.ExpiresMS}, nil
}

func sameClaim(r any, expected []byte) bool {
	actual, err := records.Canonical(r)
	return err == nil && bytes.Equal(actual, expected)
}
