//go:build darwin || linux

package peer

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestInspectRelayedClaims(t *testing.T) {
	id, p, _ := signedProbeFixture(t, 2)
	p.IssuedMS = p.Slot.EndsMS - 2
	now := time.UnixMilli(p.IssuedMS)
	ready, err := id.SignReadiness(p, []byte(readinessReply), now)
	must(t, err)
	retained, err := id.SignRetention(p, now)
	must(t, err)
	want := ClaimTime{Challenge: p.Challenge, IssuedMS: p.IssuedMS, ExpiresMS: p.Slot.EndsMS}
	for _, tc := range []struct {
		name       string
		inspect    func(LeaseSlot, [32]byte, [32]byte, []byte, time.Time) (ClaimTime, error)
		raw, other []byte
		invalid    error
	}{
		{"ready", InspectReadiness, ready, retained, ErrReadiness},
		{"retained", InspectRetention, retained, ready, ErrRetention},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.inspect(p.Slot, p.Receipt, p.Endpoint, tc.raw, now.Add(time.Millisecond))
			if got != want || err != nil {
				t.Fatalf("got %+v (%v), want %+v", got, err, want)
			}
			reject := func(raw []byte, at time.Time, receipt, endpoint [32]byte) {
				t.Helper()
				got, err := tc.inspect(p.Slot, receipt, endpoint, raw, at)
				if got != (ClaimTime{}) || !errors.Is(err, tc.invalid) {
					t.Fatalf("invalid claim returned %+v (%v)", got, err)
				}
			}
			reject(tc.raw, now.Add(-time.Nanosecond), p.Receipt, p.Endpoint)
			reject(tc.raw, time.UnixMilli(p.Slot.EndsMS), p.Receipt, p.Endpoint)
			reject(tc.raw, now, [32]byte{9}, p.Endpoint)
			reject(tc.raw, now, p.Receipt, [32]byte{9})
			tampered := bytes.Clone(tc.raw)
			tampered[len(tampered)-1] ^= 1
			for _, raw := range [][]byte{nil, make([]byte, 1025), tc.other, tampered} {
				reject(raw, now, p.Receipt, p.Endpoint)
			}
		})
	}
}
