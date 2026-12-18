//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

type node struct {
	id      *peer.Identity
	profile *profile.Profile
	db      *storage.Store
}

func openNode(t *testing.T, dir string) *node {
	t.Helper()
	p, err := profile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	db, err := storage.Open(t.Context(), p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	id, err := peer.LoadOrCreate(p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := id.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := db.BindPeer(t.Context(), id.Public()); err != nil {
		t.Fatal(err)
	}
	return &node{id, p, db}
}
func freshNode(t *testing.T) *node { return openNode(t, filepath.Join(t.TempDir(), "provider")) }

// Exact bytes of tests/fixtures/papers.tsv. The public corpus stands in for
// the pinned fixture release before the signed artifact pipeline is active.
var fixtureDigest = sha256.Sum256([]byte("p001\tA portable agent runtime\np002\tEncrypted search\np003\tDistributed search for agents\n"))

const deployment = "dep-0123456789abcdef0123456789abcdef"

func slotFor(requester, target *node, n uint32, now time.Time) Slot {
	return Slot{Network: "research", Requester: [32]byte(requester.id.Public()), Provider: [32]byte(target.id.Public()),
		Agent: [32]byte{42}, Release: fixtureDigest, Deployment: deployment, Job: fmt.Sprintf("job-%d", n),
		ID: fmt.Sprintf("lease-%d", n), Slot: n, Generation: 1, StartsMS: now.UnixMilli(), EndsMS: now.Add(time.Minute).UnixMilli(),
		Limits:            manifest.Limits{InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20, FuelPerEvent: 10_000_000, WallMS: 1000, ParallelEvents: 2},
		WorkerMemoryBytes: 128 << 20, StorageBytes: 4 << 20, TrafficBytesPerSecond: 1 << 20, Privacy: "public", Cancellation: peer.ReleaseRule}
}

// Host telemetry and qualified worker status are controlled inputs. The
// scheduler, signatures, SQLite transactions and transport are real.
func configure(t *testing.T, target *node, mode provider.Mode, now func() time.Time, slots ...Slot) Config {
	t.Helper()
	s, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 256 << 20, StorageBytes: 8 << 20, TrafficBytesPerSecond: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	// Use the same observation clock as the test advertiser on every boot.
	// The production scheduler still independently checks real sample age.
	if err := s.Update(scheduler.Sample{ObservedAt: now(), PowerKnown: true, SleepKnown: true, PressureKnown: true,
		FreeDiskBytes: 1 << 30, FreeMemoryBytes: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	cfg := provider.Config{Network: "research", Mode: mode,
		Terms: provider.Terms{Limits: slots[0].Limits, WorkerMemoryBytes: 128 << 20, RetentionSeconds: 28800},
		Runtime: func(provider.Terms) provider.RuntimeStatus {
			return provider.RuntimeStatus{Qualified: true, Isolated: true, Ready: true, ObservedAt: now()}
		}}
	ad, err := provider.New(cfg, target.id, s, now)
	if err != nil {
		t.Fatal(err)
	}
	return Config{Network: "research", Identity: target.id, Advertiser: ad, Capacity: s, Store: target.db, Approved: slots, Now: now}
}

func openManager(t *testing.T, c Config) *Manager {
	t.Helper()
	m, err := Open(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func propose(t *testing.T, c Config, requester *node, s Slot, n byte) []byte {
	t.Helper()
	offer, err := c.Advertiser.Issue(t.Context(), requester.id.Public(), [32]byte{n})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := requester.id.ProposeLease(s, offer.Envelope, offer.Offer.Nonce, c.Now())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDuplicateAndDirtyRestart(t *testing.T) {
	a, b := freshNode(t), freshNode(t)
	// Model an already-running lease. A slow restart must not make the
	// telemetry sample newer than the frozen admission clock.
	clock := testkit.NewClock(time.Now().Add(-time.Second))
	first, other := slotFor(a, b, 1, clock.Now()), slotFor(a, b, 2, clock.Now())
	c := configure(t, b, provider.ProviderOnly, clock.Now, first, other)
	m := openManager(t, c)
	raw := propose(t, c, a, first, 1)
	alternate := propose(t, c, a, first, 2)
	second := propose(t, c, a, other, 3)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := m.Reserve(ctx, a.id.Public(), raw); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	results := make(chan []byte, 16)
	for range cap(results) {
		group.Go(func() {
			ack, err := m.Reserve(t.Context(), a.id.Public(), raw)
			if err != nil {
				t.Error(err)
				return
			}
			results <- ack
		})
	}
	group.Wait()
	close(results)
	receipt := <-results
	if len(receipt) == 0 {
		t.Fatal("no acceptance")
	}
	for r := range results {
		if !bytes.Equal(r, receipt) {
			t.Fatal("distinct acknowledgements")
		}
	}
	if _, err := peer.VerifyLease(first, raw, receipt, clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reserve(t.Context(), a.id.Public(), alternate); !errors.Is(err, storage.ErrLeaseConflict) {
		t.Fatal("changed proposal", err)
	}
	if _, err := m.Reserve(t.Context(), a.id.Public(), second); err == nil {
		t.Fatal("oversubscribed")
	}
	if got := c.Capacity.Stats(); got.ActiveJobs != 2 || got.MemoryBytes != 256<<20 || got.StorageBytes != 4<<20 || got.TrafficBytesPerSecond != 1<<20 {
		t.Fatalf("reservation %+v", got)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if !c.Capacity.Stats().Draining || c.Capacity.Stats().ActiveJobs != 0 {
		t.Fatal("unsafe reuse after shutdown")
	}
	dir := b.profile.Dir()
	if err := errors.Join(b.db.Close(), b.id.Close(), b.profile.Close()); err != nil {
		t.Fatal(err)
	}
	b = openNode(t, dir)
	if !b.db.Recovered() {
		t.Fatal("dirty restart not recognized")
	}
	c = configure(t, b, provider.ProviderOnly, clock.Now, first, other)
	m = openManager(t, c)
	if c.Capacity.Stats().ActiveJobs != 2 {
		t.Fatal("missing recovery")
	}
	// Discard the original reply and retry after offer expiry.
	clock.Advance(16 * time.Second)
	got, err := m.Reserve(t.Context(), a.id.Public(), raw)
	if err != nil || !bytes.Equal(got, receipt) {
		t.Fatal("lost response", err)
	}
	if err := m.Release(t.Context(), first.ID, []byte("wrong")); !errors.Is(err, ErrDenied) {
		t.Fatal("unauthorized cleanup", err)
	}
	if err := m.Release(t.Context(), first.ID, receipt); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Reserve(t.Context(), a.id.Public(), raw); err == nil {
		t.Fatal("revived released lease")
	}
	if c.Capacity.Stats().ActiveJobs != 0 {
		t.Fatal("leaked worker slots")
	}
}

func TestSlotLimitsAndAuthorityScope(t *testing.T) {
	a, b := freshNode(t), freshNode(t)
	clock := testkit.NewClock(time.Now())
	s := slotFor(a, b, 1, clock.Now())
	c := configure(t, b, provider.ProviderOnly, clock.Now, s)
	m := openManager(t, c)
	nonce := [32]byte{42}
	o, err := c.Advertiser.Issue(t.Context(), a.id.Public(), nonce)
	if err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func(*Slot){
		"budget":     func(x *Slot) { x.MaxSpendMicrounits = 1 },
		"privacy":    func(x *Slot) { x.Privacy = "private" },
		"input":      func(x *Slot) { x.Limits.InputBytes++ },
		"reply":      func(x *Slot) { x.Limits.ReplyBytes++ },
		"fuel":       func(x *Slot) { x.Limits.FuelPerEvent++ },
		"parallel":   func(x *Slot) { x.Limits.ParallelEvents++ },
		"memory":     func(x *Slot) { x.WorkerMemoryBytes++ },
		"traffic":    func(x *Slot) { x.TrafficBytesPerSecond++ },
		"retention":  func(x *Slot) { x.EndsMS = x.StartsMS + 28800001 },
		"storage":    func(x *Slot) { x.StorageBytes = 9 << 20 },
		"network":    func(x *Slot) { x.Network = "other" },
		"release":    func(x *Slot) { x.Release[0] ^= 1 },
		"agent":      func(x *Slot) { x.Agent[0] ^= 1 },
		"generation": func(x *Slot) { x.Generation++ },
		"job":        func(x *Slot) { x.Job = "substitute" },
		"approval":   func(x *Slot) { x.ID = "substitute" },
		"window":     func(x *Slot) { x.EndsMS-- },
		"cancel":     func(x *Slot) { x.Cancellation = "rebill" },
	} {
		x := s
		modify(&x)
		raw, err := a.id.ProposeLease(x, o.Envelope, nonce, clock.Now())
		if err == nil {
			if _, err := m.Reserve(t.Context(), a.id.Public(), raw); err == nil {
				t.Fatalf("accepted %s", name)
			}
		}
	}
	raw, err := a.id.ProposeLease(s, o.Envelope, nonce, clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(raw)
	bad[len(bad)-1] ^= 1
	for _, malformed := range [][]byte{nil, make([]byte, peer.MaxProposalBytes+1), bad, append(bytes.Clone(raw), 0), o.Envelope} {
		if _, err := m.Reserve(t.Context(), a.id.Public(), malformed); err == nil {
			t.Fatal("malformed acceptance")
		}
	}
	if _, err := m.Reserve(t.Context(), b.id.Public(), raw); err == nil {
		t.Fatal("wrong authenticated peer")
	}
	if c.Capacity.Stats().ActiveJobs != 0 {
		t.Fatal("partial admission")
	}
	if _, err := Open(t.Context(), Config{}); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	overlap := s
	overlap.ID = "next"
	overlap.Job = "job-next"
	overlap.Generation++
	other := c
	other.Approved = []Slot{s, overlap}
	if _, err := Open(t.Context(), other); !errors.Is(err, ErrDenied) {
		t.Fatal("overlapping grants", err)
	}
	receipt, err := m.Reserve(t.Context(), a.id.Public(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.VerifyLease(s, bad, receipt, clock.Now()); err == nil {
		t.Fatal("forged request")
	}
	receipt[0] ^= 1
	if _, err := peer.VerifyLease(s, raw, receipt, clock.Now()); err == nil {
		t.Fatal("forged receipt")
	}
	clock.Advance(-time.Millisecond)
	if _, err := m.Reserve(t.Context(), a.id.Public(), raw); !errors.Is(err, storage.ErrLeaseClock) {
		t.Fatal("rewind", err)
	}
	clock.Advance(time.Minute + time.Millisecond)
	if err := m.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c.Capacity.Stats().ActiveJobs != 0 {
		t.Fatal("expired reservations")
	}
	if _, err := m.Reserve(t.Context(), a.id.Public(), raw); err == nil {
		t.Fatal("accepted after exclusive end")
	}
}

func TestCorruptRecoveryAndTakenBackGrant(t *testing.T) {
	for _, test := range []string{"corrupt receipt", "corrupt quantities", "different release", "different provider", "insufficient capacity", "drained", "closed store"} {
		t.Run(test, func(t *testing.T) {
			a, b := freshNode(t), freshNode(t)
			s := slotFor(a, b, 1, time.Now())
			c := configure(t, b, provider.ProviderOnly, time.Now, s)
			raw := propose(t, c, a, s, 9)
			when := c.Now()
			receipt, err := b.id.AcceptLease(s, raw, when)
			if err != nil {
				t.Fatal(err)
			}
			req, err := peer.OpenLeaseRequest(raw, a.id.Public())
			if err != nil {
				t.Fatal(err)
			}
			rec := makeRecord(s, raw, receipt, req.OfferHash, when.UnixMilli())
			switch test {
			case "corrupt receipt":
				rec.Receipt[0] ^= 1
			case "corrupt quantities":
				rec.Reserved.MemoryBytes--
			case "different release":
				c.Approved[0].Release[0] ^= 1
			case "different provider":
				c.Approved[0].Provider = [32]byte(a.id.Public())
			case "insufficient capacity":
				r, err := c.Capacity.Reserve(t.Context(), scheduler.Job{ID: "another", MemoryBytes: 1})
				if err != nil {
					t.Fatal(err)
				}
				defer r.Release()
			case "drained":
				c.Capacity.Drain()
			}
			if err := b.db.HoldLease(t.Context(), rec, rec.Reserved); err != nil {
				t.Fatal(err)
			}
			if test == "closed store" {
				if err := b.db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Open(t.Context(), c); err == nil {
				t.Fatal("unauthorized restore")
			}
			if got := c.Capacity.Stats().ActiveJobs; got != 0 && test != "insufficient capacity" {
				t.Fatal("partial restore", got)
			}
		})
	}
}

func TestAutomaticExpiryAndConcurrentShutdown(t *testing.T) {
	a, b := freshNode(t), freshNode(t)
	s := slotFor(a, b, 1, time.Now())
	s.EndsMS = s.StartsMS + 1000
	c := configure(t, b, provider.ProviderOnly, time.Now, s)
	m := openManager(t, c)
	raw := propose(t, c, a, s, 11)
	if _, err := m.Reserve(t.Context(), a.id.Public(), raw); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for c.Capacity.Stats().ActiveJobs != 0 {
		if time.Now().After(deadline) {
			t.Fatal("expiry callback did not release reservations")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if time.Now().UnixMilli() < s.EndsMS {
		t.Fatal("released before exclusive end")
	}
	var g sync.WaitGroup
	for range 4 {
		g.Go(func() { _ = m.Close() })
		g.Go(func() {
			if _, err := m.Reserve(t.Context(), a.id.Public(), raw); err == nil {
				t.Error("accepted expired reservation")
			}
		})
	}
	g.Wait()
	if _, err := m.Reserve(t.Context(), a.id.Public(), raw); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestDrainingBeforeAdmissionAndRefusedStore(t *testing.T) {
	for _, reason := range []string{"drain", "closed"} {
		a, b := freshNode(t), freshNode(t)
		s := slotFor(a, b, 1, time.Now())
		c := configure(t, b, provider.ProviderOnly, time.Now, s)
		m := openManager(t, c)
		raw := propose(t, c, a, s, 1)
		if reason == "drain" {
			c.Capacity.Drain()
		} else if err := b.db.Close(); err != nil {
			t.Fatal(err)
		}
		if receipt, err := m.Reserve(t.Context(), a.id.Public(), raw); err == nil || len(receipt) != 0 || c.Capacity.Stats().ActiveJobs != 0 {
			t.Fatal("returned uncommitted receipt", reason, err)
		}
	}
}

func TestOneOfferCannotReserveAnotherSlotEvenAfterRelease(t *testing.T) {
	a, b := freshNode(t), freshNode(t)
	s1, s2 := slotFor(a, b, 1, time.Now()), slotFor(a, b, 2, time.Now())
	c := configure(t, b, provider.ProviderOnly, time.Now, s1, s2)
	m := openManager(t, c)
	nonce := [32]byte{4}
	o, err := c.Advertiser.Issue(t.Context(), a.id.Public(), nonce)
	if err != nil {
		t.Fatal(err)
	}
	raw1, err := a.id.ProposeLease(s1, o.Envelope, nonce, c.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := a.id.ProposeLease(s2, o.Envelope, nonce, c.Now())
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := m.Reserve(t.Context(), a.id.Public(), raw1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.VerifyLease(s2, raw2, receipt, c.Now()); err == nil {
		t.Fatal("rebound receipt")
	}
	if err := m.Release(t.Context(), s1.ID, receipt); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{raw1, raw2} {
		ack, err := m.Reserve(t.Context(), a.id.Public(), raw)
		if !errors.Is(err, storage.ErrLeaseConflict) || len(ack) > 0 || c.Capacity.Stats().ActiveJobs != 0 {
			t.Fatal("terminal replay or retained tentative slots", err)
		}
	}
}
