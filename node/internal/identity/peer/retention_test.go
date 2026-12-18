//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"math"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/runtime/paper"
)

func TestRetentionPinsExactBuild(t *testing.T) {
	id, p, now := signedProbeFixture(t, 3)
	digest, err := hex.DecodeString("0786b0824767417272f9c9dfcfb10706eef1500dc5153d55de1c41a90bb94d93")
	must(t, err)
	compact := [32]byte(digest)
	const size = 21584
	original, err := id.SignRetention(p, now)
	must(t, err)
	raw, err := id.SignRetentionFor(p, compact, size, now)
	must(t, err)
	must(t, VerifyRetentionFor(p, raw, compact, size, now))
	claim, err := InspectRetentionFor(p.Slot, p.Receipt, p.Endpoint, raw, compact, size, now)
	must(t, err)
	if claim.Challenge != p.Challenge || claim.IssuedMS != p.IssuedMS {
		t.Fatal("proof lost probe binding")
	}
	record, err := records.OpenTyped[retentionRecord](original, id.Public())
	must(t, err)
	record.Component, record.Size = compact, size
	body, err := records.Canonical(record)
	must(t, err)
	must(t, records.Verify(raw, id.Public(), body))
	if VerifyRetention(p, raw, now) == nil || VerifyRetentionFor(p, original, compact, size, now) == nil ||
		VerifyRetentionFor(p, raw, compact, size, now.Add(probeTTL)) == nil {
		t.Fatal("accepted substituted or expired retention")
	}
	if _, err := InspectRetention(p.Slot, p.Receipt, p.Endpoint, raw, now); err == nil {
		t.Fatal("legacy inspection accepted compact build")
	}
	// A provider with its own signing key can sign arbitrary fields. Even a
	// caller repeating the exact same unapproved pair must fail closed.
	for _, invalid := range []struct {
		hash [32]byte
		size uint32
	}{{compact, paper.ComponentBytes}, {referenceRetentionDigest(), size}, {[32]byte{1}, size}, {compact, 0}} {
		record.Component, record.Size = invalid.hash, uint64(invalid.size)
		body, err := records.Canonical(record)
		must(t, err)
		signed, err := records.Seal(id.state.private, body)
		must(t, err)
		if b, err := id.SignRetentionFor(p, invalid.hash, invalid.size, now); b != nil || !errors.Is(err, ErrRetention) {
			t.Fatal("signed unapproved pair")
		}
		if VerifyRetentionFor(p, signed, invalid.hash, invalid.size, now) == nil {
			t.Fatal("accepted unapproved pair")
		}
		if _, err := InspectRetentionFor(p.Slot, p.Receipt, p.Endpoint, signed, invalid.hash, invalid.size, now); err == nil {
			t.Fatal("displayed unapproved pair")
		}
	}
	p.Slot.StorageBytes = 29083
	_, err = id.SignRetentionFor(p, compact, size, now)
	must(t, err)
	p.Slot.StorageBytes--
	if b, err := id.SignRetentionFor(p, compact, size, now); b != nil || !errors.Is(err, ErrRetention) {
		t.Fatal("compact build lowered reservation floor")
	}
}

func TestRetentionExactRecordAndHostileSignatures(t *testing.T) {
	id, p, now := signedProbeFixture(t, 2)
	raw, err := id.SignRetention(p, now)
	must(t, err)
	must(t, VerifyRetention(p, raw, now))
	slot, err := records.Canonical(p.Slot)
	must(t, err)
	component, err := hex.DecodeString("9f7651f28bb3e00ba5853c558673c6e534d615560690e1c47d557c60fb9523eb")
	must(t, err)
	want := map[uint64]any{
		1: "bunker/paper-retention", 2: uint64(1), 3: sha256.Sum256(slot),
		4: p.Receipt, 5: p.Endpoint, 6: p.Challenge, 7: p.Slot.Requester, 8: p.Slot.Provider,
		9: p.Slot.Release, 10: p.IssuedMS, 11: p.IssuedMS + 15000, 12: component, 13: uint64(29083), 14: p.Slot.EndsMS,
	}
	body, err := records.Canonical(want)
	must(t, err)
	must(t, records.Verify(raw, id.Public(), body))
	again, err := id.SignRetention(p, now.Add(time.Second))
	must(t, err)
	if len(raw) > 1024 || !bytes.Equal(again, raw) {
		t.Fatal("unstable or oversized retention record")
	}
	deny := func(b []byte) {
		t.Helper()
		if err := VerifyRetention(p, b, now); !errors.Is(err, ErrRetention) {
			t.Fatal("accepted invalid proof", err)
		}
	}
	signed := func(m map[uint64]any) []byte {
		t.Helper()
		payload, err := records.Canonical(m)
		must(t, err)
		b, err := records.Seal(id.state.private, payload)
		must(t, err)
		return b
	}
	// The signer controls its own key. Every independently reconstructed
	// field must still match when a provider signs a competing claim.
	for field, replacement := range map[uint64]any{
		1: "bunker/paper-readiness", 2: 2, 3: [32]byte{9}, 4: [32]byte{9}, 5: [32]byte{9},
		6: [32]byte{9}, 7: p.Slot.Provider, 8: p.Slot.Requester, 9: [32]byte{9},
		10: p.IssuedMS + 1, 11: p.IssuedMS + 15001, 12: [32]byte{9}, 13: 29084, 14: p.Slot.EndsMS - 1, 15: 1,
	} {
		m := maps.Clone(want)
		m[field] = replacement
		deny(signed(m))
	}
	m := maps.Clone(want)
	delete(m, 14)
	deny(signed(m))
	changed := bytes.Clone(raw)
	changed[len(changed)-1] ^= 1
	for _, bad := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), 0), changed, make([]byte, MaxRetentionBytes+1)} {
		deny(bad)
	}
	candidate, err := id.SignReadiness(p, []byte(readinessReply), now)
	must(t, err)
	deny(candidate)
	if reply, err := VerifyReadiness(p, raw, now); err == nil || reply != nil {
		t.Fatal("retention counted as readiness")
	}
}

func TestRetentionRemoteScopeAndExpiry(t *testing.T) {
	id, p, now := signedProbeFixture(t, 3)
	raw, err := id.SignRetention(p, now)
	must(t, err)
	for _, change := range []func(*Probe){
		func(q *Probe) { q.Slot.Slot = 1 },
		func(q *Probe) { q.Slot.Slot = 4 },
		func(q *Probe) { q.Slot.Requester = q.Slot.Provider },
		func(q *Probe) { q.Slot.StorageBytes = 29082 },
		func(q *Probe) { q.Slot.Privacy = "private" },
		func(q *Probe) { q.Slot.Limits.FuelPerEvent++ },
		func(q *Probe) { q.Slot.MaxSpendMicrounits++ },
		func(q *Probe) { q.Receipt = [32]byte{} },
		func(q *Probe) { q.Endpoint = [32]byte{} },
		func(q *Probe) { q.Challenge = [32]byte{} },
		func(q *Probe) { q.IssuedMS-- },
	} {
		q := p
		change(&q)
		if b, err := id.SignRetention(q, now); !errors.Is(err, ErrRetention) || b != nil {
			t.Fatal("invalid retention scope", err)
		}
		if VerifyRetention(q, raw, now) == nil {
			t.Fatal("invalid retention scope verified")
		}
	}
	for _, signer := range []*Identity{nil, {}, load(t, privateProfile(t))} {
		if b, err := signer.SignRetention(p, now); err == nil || b != nil {
			t.Fatal("invalid signer")
		}
	}
	for _, change := range []func(*Probe){
		func(q *Probe) { q.Slot.Slot = 2 },
		func(q *Probe) { q.Slot.Network = "other" },
		func(q *Probe) { q.Slot.Generation++ },
		func(q *Probe) { q.Slot.EndsMS++ },
		func(q *Probe) { q.Receipt[1]++ },
		func(q *Probe) { q.Endpoint[1]++ },
		func(q *Probe) { q.Challenge[1]++ },
	} {
		q := p
		change(&q)
		if VerifyRetention(q, raw, now) == nil {
			t.Fatal("proof transferred to another scope")
		}
	}
	for _, tc := range []struct {
		delta        time.Duration
		sign, verify bool
	}{
		{-time.Nanosecond, false, false}, {0, true, true}, {10*time.Second - time.Nanosecond, true, true},
		{10 * time.Second, false, true}, {15*time.Second - time.Nanosecond, false, true}, {15 * time.Second, false, false},
	} {
		at := now.Add(tc.delta)
		if _, err := id.SignRetention(p, at); (err == nil) != tc.sign {
			t.Fatal("sign window", tc.delta)
		}
		if err := VerifyRetention(p, raw, at); (err == nil) != tc.verify {
			t.Fatal("verification window", tc.delta)
		}
	}
	p.Slot.StartsMS, p.Slot.EndsMS, p.IssuedMS = math.MaxInt64-51, math.MaxInt64, math.MaxInt64-30
	end := time.UnixMilli(p.Slot.EndsMS)
	raw, err = id.SignRetention(p, end.Add(-time.Nanosecond))
	must(t, err)
	record, err := records.OpenTyped[retentionRecord](raw, id.Public())
	must(t, err)
	if record.ExpiresMS != p.Slot.EndsMS || record.RetainedUntilMS != p.Slot.EndsMS || VerifyRetention(p, raw, end) == nil {
		t.Fatal("proof crossed lease end")
	}
}

func TestRetentionConcurrentClose(t *testing.T) {
	id, p, now := signedProbeFixture(t, 2)
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			raw, err := id.SignRetention(p, now)
			if err == nil {
				if VerifyRetention(p, raw, now) != nil {
					t.Error("partial signature")
				}
			} else if !errors.Is(err, ErrRetention) || raw != nil {
				t.Error("unexpected close result")
			}
		})
	}
	must(t, id.Close())
	group.Wait()
	if raw, err := id.SignRetention(p, now); err == nil || raw != nil {
		t.Fatal("closed identity signed")
	}
}
