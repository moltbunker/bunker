//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
)

func readinessFixture(t *testing.T) (*Identity, Probe, time.Time) {
	t.Helper()
	return signedProbeFixture(t, 1)
}

func signedProbeFixture(t *testing.T, number uint32) (*Identity, Probe, time.Time) {
	t.Helper()
	provider, requester := load(t, privateProfile(t)), load(t, privateProfile(t))
	now := time.UnixMilli(1_800_000_000_123)
	slot := LeaseSlot{
		Network: "research", Provider: [32]byte(provider.Public()), Requester: [32]byte(requester.Public()),
		Agent: [32]byte{1}, Release: [32]byte{2}, Deployment: "dep-0123456789abcdef0123456789abcdef",
		Job: "job-1", ID: "lease-1", Slot: number, Generation: 1,
		StartsMS: now.UnixMilli(), EndsMS: now.Add(time.Minute).UnixMilli(),
		Limits: manifest.Limits{InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20,
			FuelPerEvent: 10_000_000, WallMS: 1000, ParallelEvents: 2},
		WorkerMemoryBytes: 128 << 20, StorageBytes: 4 << 20, TrafficBytesPerSecond: 1 << 20,
		Privacy: "public", Cancellation: ReleaseRule,
	}
	offer := ResourceOffer{
		Network: slot.Network, Provider: slot.Provider, Requester: slot.Requester, Nonce: [32]byte{3},
		IssuedMS: slot.StartsMS, ExpiresMS: slot.StartsMS + 5000,
		Capacity:  OfferCapacity{MaxJobs: 2, MemoryBytes: 256 << 20, StorageBytes: 4 << 20, TrafficBytesPerSecond: 1 << 20},
		Terms:     OfferTerms{Limits: slot.Limits, WorkerMemoryBytes: slot.WorkerMemoryBytes, RetentionSeconds: 60},
		Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
	}
	hint, err := provider.SignOffer(offer)
	must(t, err)
	request, err := requester.ProposeLease(slot, hint, offer.Nonce, now)
	must(t, err)
	receipt, err := provider.AcceptLease(slot, request, now)
	must(t, err)
	_, err = VerifyLease(slot, request, receipt, now)
	must(t, err)
	return provider, Probe{
		Slot: slot, Receipt: sha256.Sum256(receipt), Endpoint: sha256.Sum256([]byte("test contact")),
		Challenge: [32]byte{4}, IssuedMS: now.UnixMilli(),
	}, now
}

func TestReadinessExactRecord(t *testing.T) {
	id, p, now := readinessFixture(t)
	reply := []byte("p002\np003")
	raw, err := id.SignReadiness(p, reply, now.Add(time.Second))
	must(t, err)
	if len(raw) > 1024 {
		t.Fatal("oversized readiness proof")
	}
	slot, err := records.Canonical(p.Slot)
	must(t, err)
	expected, err := records.Canonical(map[uint64]any{
		1: "bunker/paper-readiness", 2: uint64(1), 3: sha256.Sum256(slot),
		4: p.Receipt, 5: p.Endpoint, 6: p.Challenge, 7: p.Slot.Requester, 8: p.Slot.Provider,
		9: p.Slot.Release, 10: p.IssuedMS, 11: p.IssuedMS + 15000, 12: []byte("p002\np003"),
	})
	must(t, err)
	must(t, records.Verify(raw, id.Public(), expected))
	reply[0] = 0
	for range 2 {
		verified, err := VerifyReadiness(p, raw, now.Add(14*time.Second))
		must(t, err)
		if string(verified) != "p002\np003" {
			t.Fatal("incorrect reference result")
		}
		verified[0] = 0
	}
	// Consuming the caller's single-use challenge is deliberately external.
	if _, err := VerifyReadiness(p, raw, now.Add(15*time.Second)); !errors.Is(err, ErrReadiness) {
		t.Fatal("stale proof accepted")
	}
}

func TestReadinessPinsEveryBinding(t *testing.T) {
	id, p, now := readinessFixture(t)
	raw, err := id.SignReadiness(p, []byte(readinessReply), now)
	must(t, err)
	other := load(t, privateProfile(t))
	key := [32]byte(other.Public())
	for name, change := range map[string]func(*Probe){
		"receipt":    func(q *Probe) { q.Receipt[0] ^= 1 },
		"endpoint":   func(q *Probe) { q.Endpoint[0] ^= 1 },
		"challenge":  func(q *Probe) { q.Challenge[0] ^= 1 },
		"issue":      func(q *Probe) { q.IssuedMS++ },
		"network":    func(q *Probe) { q.Slot.Network = "other" },
		"provider":   func(q *Probe) { q.Slot.Provider = key },
		"requester":  func(q *Probe) { q.Slot.Requester = key },
		"agent":      func(q *Probe) { q.Slot.Agent[1]++ },
		"release":    func(q *Probe) { q.Slot.Release[1]++ },
		"deployment": func(q *Probe) { q.Slot.Deployment = "dep-11111111111111111111111111111111" },
		"job":        func(q *Probe) { q.Slot.Job = "job-2" },
		"lease":      func(q *Probe) { q.Slot.ID = "lease-2" },
		"slot":       func(q *Probe) { q.Slot.Slot++ },
		"generation": func(q *Probe) { q.Slot.Generation++ },
		"start":      func(q *Probe) { q.Slot.StartsMS-- },
		"end":        func(q *Probe) { q.Slot.EndsMS++ },
		"worker":     func(q *Probe) { q.Slot.WorkerMemoryBytes++ },
		"storage":    func(q *Probe) { q.Slot.StorageBytes++ },
		"traffic":    func(q *Probe) { q.Slot.TrafficBytesPerSecond++ },
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			change(&q)
			if !q.Slot.Valid() {
				t.Fatal("substitution must itself be a valid slot")
			}
			if reply, err := VerifyReadiness(q, raw, now.Add(time.Second)); err == nil || reply != nil {
				t.Fatal("proof transferred to a different probe")
			}
		})
	}
	for _, signer := range []*Identity{other, nil, {}} {
		if out, err := signer.SignReadiness(p, []byte(readinessReply), now); err == nil || out != nil {
			t.Fatal("accepted wrong signing identity")
		}
	}
}

func TestReadinessRejectsInvalidScopeAndReplies(t *testing.T) {
	id, p, now := readinessFixture(t)
	for _, answer := range []string{"", "p002", "p003\np002", "p002\np003\n", "p002\np003\x00", "arbitrary data"} {
		if out, err := id.SignReadiness(p, []byte(answer), now); err == nil || out != nil {
			t.Fatal("signed an unexpected reply")
		}
	}
	for name, change := range map[string]func(*Probe){
		"receipt":         func(q *Probe) { q.Receipt = [32]byte{} },
		"endpoint":        func(q *Probe) { q.Endpoint = [32]byte{} },
		"challenge":       func(q *Probe) { q.Challenge = [32]byte{} },
		"pre-start-issue": func(q *Probe) { q.IssuedMS-- },
		"future":          func(q *Probe) { q.IssuedMS++ },
		"prefetch":        func(q *Probe) { q.Slot.StartsMS++ },
		"expired":         func(q *Probe) { q.Slot.StartsMS--; q.Slot.EndsMS = q.IssuedMS },
		"negative":        func(q *Probe) { q.IssuedMS = math.MinInt64 },
		"privacy":         func(q *Probe) { q.Slot.Privacy = "private" },
		"charge":          func(q *Probe) { q.Slot.MaxSpendMicrounits++ },
		"cancellation":    func(q *Probe) { q.Slot.Cancellation = "" },
		"input":           func(q *Probe) { q.Slot.Limits.InputBytes-- },
		"state":           func(q *Probe) { q.Slot.Limits.StateBytes++ },
		"reply":           func(q *Probe) { q.Slot.Limits.ReplyBytes++ },
		"effects":         func(q *Probe) { q.Slot.Limits.EffectsPerEvent++ },
		"memory":          func(q *Probe) { q.Slot.Limits.WasmMemoryBytes-- },
		"fuel":            func(q *Probe) { q.Slot.Limits.FuelPerEvent++ },
		"wall":            func(q *Probe) { q.Slot.Limits.WallMS-- },
		"parallel":        func(q *Probe) { q.Slot.Limits.ParallelEvents-- },
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			change(&q)
			if out, err := id.SignReadiness(q, []byte(readinessReply), now); err == nil || out != nil {
				t.Fatal("signed an invalid probe")
			}
		})
	}
}

func TestReadinessWindowsAndOverflow(t *testing.T) {
	id, p, now := readinessFixture(t)
	reply := []byte(readinessReply)
	raw, err := id.SignReadiness(p, reply, now)
	must(t, err)
	for _, tc := range []struct {
		at           time.Time
		sign, verify bool
	}{
		{now.Add(-time.Nanosecond), false, false},
		{now, true, true},
		{now.Add(10*time.Second - time.Nanosecond), true, true},
		{now.Add(10 * time.Second), false, true},
		{now.Add(15*time.Second - time.Nanosecond), false, true},
		{now.Add(15 * time.Second), false, false},
		// UnixMilli would wrap to exactly the valid issue time.
		{time.Unix(now.Unix()+1<<61, int64(now.Nanosecond())), false, false},
		{time.Unix(now.Unix()-1<<61, int64(now.Nanosecond())), false, false},
	} {
		if _, err := id.SignReadiness(p, reply, tc.at); (err == nil) != tc.sign {
			t.Errorf("wrong signing boundary at %v", tc.at)
		}
		if _, err := VerifyReadiness(p, raw, tc.at); (err == nil) != tc.verify {
			t.Errorf("wrong verification boundary at %v", tc.at)
		}
	}
	p.Slot.StartsMS = math.MaxInt64 - 51
	p.Slot.EndsMS = math.MaxInt64
	p.IssuedMS = math.MaxInt64 - 30
	end := time.UnixMilli(p.Slot.EndsMS)
	raw, err = id.SignReadiness(p, reply, end.Add(-time.Nanosecond))
	must(t, err)
	record, err := records.OpenTyped[readinessRecord](raw, id.Public())
	must(t, err)
	if record.ExpiresMS != p.Slot.EndsMS {
		t.Fatal("expiry escaped lease")
	}
	_, err = VerifyReadiness(p, raw, end.Add(-time.Nanosecond))
	must(t, err)
	if _, err := id.SignReadiness(p, reply, end); err == nil {
		t.Fatal("signed at lease end")
	}
	if _, err := VerifyReadiness(p, raw, end); err == nil {
		t.Fatal("verified at lease end")
	}
}

func TestReadinessRejectsMalformedAndHostileProofs(t *testing.T) {
	id, p, now := readinessFixture(t)
	raw, err := id.SignReadiness(p, []byte(readinessReply), now)
	must(t, err)
	reject := func(proof []byte) {
		t.Helper()
		if reply, err := VerifyReadiness(p, proof, now); err == nil || reply != nil {
			t.Fatal("accepted malformed or hostile proof")
		}
	}
	modified := bytes.Clone(raw)
	modified[len(modified)-1] ^= 1
	for _, proof := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), 0), modified, make([]byte, MaxReadinessBytes+1)} {
		reject(proof)
	}
	record, err := records.OpenTyped[readinessRecord](raw, id.Public())
	must(t, err)
	for _, change := range []func(*readinessRecord){
		func(r *readinessRecord) { r.Domain = "bunker/lease-acceptance" },
		func(r *readinessRecord) { r.Major++ },
		func(r *readinessRecord) { r.Reply = []byte("p002") },
		func(r *readinessRecord) { r.ExpiresMS++ },
		func(r *readinessRecord) { r.ExpiresMS-- },
	} {
		altered := record
		change(&altered)
		payload, err := records.Canonical(altered)
		must(t, err)
		signed, err := records.Seal(id.state.private, payload)
		must(t, err)
		reject(signed)
	}
}

func TestReadinessConcurrentClose(t *testing.T) {
	id, p, now := readinessFixture(t)
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			raw, err := id.SignReadiness(p, []byte(readinessReply), now)
			if err == nil {
				if _, err = VerifyReadiness(p, raw, now); err != nil {
					t.Error("partially signed readiness response")
				}
			} else if !errors.Is(err, ErrReadiness) || raw != nil {
				t.Error("unexpected close result")
			}
		})
	}
	must(t, id.Close())
	group.Wait()
	if raw, err := id.SignReadiness(p, []byte(readinessReply), now); err == nil || raw != nil {
		t.Fatal("closed identity signed a response")
	}
}
