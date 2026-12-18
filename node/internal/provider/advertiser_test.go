//go:build darwin || linux

package provider

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/testkit"
)

func publicTerms() Terms {
	return Terms{Limits: manifest.Limits{InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20,
		FuelPerEvent: 10_000_000, WallMS: 1000, ParallelEvents: 2}, WorkerMemoryBytes: 128 << 20, RetentionSeconds: 28800}
}

// Test-only qualification signal. Offers do not execute or qualify a worker.
func fixture(t *testing.T, mode Mode) (*Advertiser, ed25519.PublicKey, *testkit.Clock) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	id, err := peer.LoadOrCreate(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := id.Close(); err != nil {
			t.Error(err)
		}
	})
	client, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 4, MemoryBytes: 512 << 20, StorageBytes: 2 << 30, TrafficBytesPerSecond: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Now()
	if err := capacity.Update(scheduler.Sample{ObservedAt: observed, PowerKnown: true, SleepKnown: true, PressureKnown: true,
		FreeDiskBytes: 1 << 30, FreeMemoryBytes: 2 << 30}); err != nil {
		t.Fatal(err)
	}
	clock := testkit.NewClock(observed.Add(time.Millisecond))
	status := RuntimeStatus{Qualified: true, Isolated: true, Ready: true, ObservedAt: observed}
	a, err := New(Config{Network: "research", Mode: mode, Terms: publicTerms(), Runtime: func(terms Terms) RuntimeStatus {
		if terms != publicTerms() {
			t.Error("unexpected service class")
		}
		return status
	}}, id, capacity, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	return a, client, clock
}

func TestLocalOnlyHybrid(t *testing.T) {
	a, remote, clock := fixture(t, Hybrid)
	ctx := t.Context()
	cfg := a.config
	cfg.LocalOnly = true
	local, err := New(cfg, a.identity, a.capacity, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := local.Issue(ctx, remote, [32]byte{1}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("gave peer a local-only offer")
	}
	foreign, err := a.Issue(ctx, remote, [32]byte{2})
	if err != nil || !errors.Is(local.CheckAdmission(ctx, a.capacity, foreign.Offer), ErrUnavailable) {
		t.Fatal("accepted a remote offer issued before the mode change", err)
	}
	self, err := local.Local(ctx)
	if err != nil || local.CheckAdmission(ctx, a.capacity, self.Offer) != nil {
		t.Fatal("local reservation unavailable", err)
	}
	local.SetOffering(false)
	if _, err := local.Local(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatal("local offer bypassed drain")
	}
	for _, mode := range []Mode{Personal, ProviderOnly} {
		cfg.Mode = mode
		if _, err := New(cfg, a.identity, a.capacity, clock.Now); !errors.Is(err, ErrConfig) {
			t.Fatal("accepted inconsistent mode", mode, err)
		}
	}
}

func TestOfferCannotOutliveStage(t *testing.T) {
	a, requester, clock := fixture(t, ProviderOnly)
	ctx := t.Context()
	a.config.OfferUntil = clock.Now().Add(2 * time.Second)
	nonce := [32]byte{9}
	a.SetOffering(false)
	if _, err := a.Issue(ctx, requester, nonce); !errors.Is(err, ErrUnavailable) {
		t.Fatal("signed offer during setup", err)
	}
	a.SetOffering(true)
	offer, err := a.Issue(ctx, requester, nonce)
	if err != nil || offer.Offer.ExpiresMS != a.config.OfferUntil.UnixMilli() {
		t.Fatal("stage window was not applied", err)
	}
	if _, err := Verify(offer.Envelope, "research", a.identity.Public(), requester, nonce, clock.Now()); err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Second)
	if _, err := a.Issue(ctx, requester, [32]byte{3}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("offer after stage end", err)
	}
	if err := a.CheckAdmission(ctx, a.capacity, offer.Offer); !errors.Is(err, ErrUnavailable) {
		t.Fatal("reservation after stage end", err)
	}
}

func TestModesAndSignedOffer(t *testing.T) {
	nonce := [32]byte{1}
	for _, tc := range []struct {
		mode            Mode
		author, provide bool
	}{{Personal, true, false}, {ProviderOnly, false, true}, {Hybrid, true, true}, {Mode(255), false, false}} {
		if tc.mode.CanAuthor() != tc.author || tc.mode.CanProvide() != tc.provide {
			t.Fatal("incorrect roles")
		}
	}
	a, client, c := fixture(t, Personal)
	if _, err := a.Issue(t.Context(), client, nonce); !errors.Is(err, ErrUnavailable) {
		t.Fatal("personal advertised")
	}
	a, client, c = fixture(t, ProviderOnly)
	if _, err := a.Local(t.Context()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("provider-only acted as author")
	}
	if _, err := a.Issue(t.Context(), a.identity.Public(), nonce); !errors.Is(err, ErrUnavailable) {
		t.Fatal("provider-only self offer")
	}
	raw, err := a.Issue(t.Context(), client, nonce)
	if err != nil {
		t.Fatal(err)
	}
	pub := a.identity.Public()
	signed, err := Verify(raw.Envelope, "research", pub, client, nonce, c.Now())
	if err != nil || signed.Offer != raw.Offer || signed.Offer.Terms != publicTerms() ||
		signed.Offer.Capacity.StorageBytes != 1<<30-scheduler.ControlDiskBytes || signed.Offer.ChargeMicrounits != 0 {
		t.Fatal("invalid offer", err)
	}
	second, err := a.Issue(t.Context(), client, nonce)
	if err != nil || !bytes.Equal(signed.Envelope, second.Envelope) {
		t.Fatal("nondeterministic signature")
	}
	raw.Envelope[0] ^= 1
	if bytes.Equal(raw.Envelope, signed.Envelope) {
		t.Fatal("alias")
	}
	if err := a.identity.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Issue(t.Context(), client, nonce); !errors.Is(err, ErrUnavailable) {
		t.Fatal("signed after close")
	}

	hybrid, _, _ := fixture(t, Hybrid)
	h, err := hybrid.Local(t.Context())
	if err != nil || h.Offer.Provider != h.Offer.Requester {
		t.Fatal("missing local hybrid hint", err)
	}
}

func TestOfferRejectsReplayScopeExpiryAndMalformedInput(t *testing.T) {
	a, client, c := fixture(t, ProviderOnly)
	nonce := [32]byte{1}
	o, err := a.Issue(t.Context(), client, nonce)
	if err != nil {
		t.Fatal(err)
	}
	p := a.identity.Public()
	now := c.Now()
	badSig := bytes.Clone(o.Envelope)
	badSig[len(badSig)-1] ^= 1
	for _, raw := range [][]byte{nil, make([]byte, peer.MaxOfferBytes+1), badSig, o.Envelope[:3], append(bytes.Clone(o.Envelope), 0)} {
		if _, err := Verify(raw, "research", p, client, nonce, now); err == nil {
			t.Fatal("malformed record accepted")
		}
	}
	for name, tc := range map[string]struct {
		network             string
		provider, requester ed25519.PublicKey
		challenge           [32]byte
		at                  time.Time
	}{
		"network":   {"other", p, client, nonce, now},
		"provider":  {"research", client, client, nonce, now},
		"requester": {"research", p, p, nonce, now},
		"nonce":     {"research", p, client, [32]byte{2}, now},
		"future":    {"research", p, client, nonce, time.UnixMilli(o.Offer.IssuedMS - 1)},
		"expired":   {"research", p, client, nonce, time.UnixMilli(o.Offer.ExpiresMS)},
	} {
		if _, err := Verify(o.Envelope, tc.network, tc.provider, tc.requester, tc.challenge, tc.at); err == nil {
			t.Fatalf("accepted %s offer", name)
		}
	}
}

// Use a malicious synthetic signer so rejection is independent of the honest
// node's pre-sign validation and still exercises a genuine COSE envelope.
func TestSignedOfferClosedProfile(t *testing.T) {
	a, client, c := fixture(t, ProviderOnly)
	nonce := [32]byte{9}
	signed, err := a.Issue(t.Context(), client, nonce)
	if err != nil {
		t.Fatal(err)
	}
	pub, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	type record struct {
		Domain     string `cbor:"1,keyasint"`
		Major      uint64 `cbor:"2,keyasint"`
		Body       Offer  `cbor:"3,keyasint"`
		Unexpected uint64 `cbor:"4,keyasint,omitempty"`
	}
	for name, mutate := range map[string]func(*record){
		"valid":     func(r *record) {},
		"domain":    func(r *record) { r.Domain = "bunker/peer-invitation" },
		"major":     func(r *record) { r.Major = 2 },
		"unknown":   func(r *record) { r.Unexpected = 1 },
		"issuer":    func(r *record) { r.Body.Provider = [32]byte(client) },
		"identity":  func(r *record) { r.Body.Requester = [32]byte{} },
		"lifetime":  func(r *record) { r.Body.ExpiresMS = r.Body.IssuedMS + 15001 },
		"zero":      func(r *record) { r.Body.Capacity.MaxJobs = 0 },
		"storage":   func(r *record) { r.Body.Capacity.StorageBytes = 0 },
		"memory":    func(r *record) { r.Body.Capacity.MemoryBytes = 1 },
		"overhead":  func(r *record) { r.Body.Terms.WorkerMemoryBytes = 64 << 20 },
		"private":   func(r *record) { r.Body.Privacy = "private" },
		"state":     func(r *record) { r.Body.Terms.Limits.StateBytes = 1 },
		"effects":   func(r *record) { r.Body.Terms.Limits.EffectsPerEvent = 1 },
		"parallel":  func(r *record) { r.Body.Terms.Limits.ParallelEvents = 0 },
		"fuel":      func(r *record) { r.Body.Terms.Limits.FuelPerEvent = ^uint64(0) },
		"wasm":      func(r *record) { r.Body.Terms.Limits.WasmMemoryBytes = 64<<20 + 1 },
		"retention": func(r *record) { r.Body.Terms.RetentionSeconds = 86401 },
		"cost":      func(r *record) { r.Body.ChargeMicrounits = 1 },
	} {
		r := record{Domain: "bunker/provider-offer", Major: 1, Body: signed.Offer}
		r.Body.Provider = [32]byte(pub)
		mutate(&r)
		body, err := records.Canonical(r)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := records.Seal(k, body)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Verify(raw, "research", pub, client, nonce, c.Now())
		if (err == nil) != (name == "valid") {
			t.Fatalf("profile %s: %v", name, err)
		}
	}
}

func TestOfferAvailabilityAndCancellation(t *testing.T) {
	a, client, c := fixture(t, ProviderOnly)
	nonce := [32]byte{3}
	denied := func() {
		t.Helper()
		if _, err := a.Issue(t.Context(), client, nonce); !errors.Is(err, ErrUnavailable) {
			t.Fatal("unsafe capacity", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.Issue(ctx, client, nonce); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	ready := a.config.Runtime
	a.config.Runtime = nil
	denied()
	for _, bad := range []RuntimeStatus{
		{}, {Isolated: true, Ready: true, ObservedAt: c.Now()}, {Qualified: true, Ready: true, ObservedAt: c.Now()},
		{Qualified: true, Isolated: true, ObservedAt: c.Now()},
		{Qualified: true, Isolated: true, Ready: true, ObservedAt: c.Now().Add(time.Second)},
		{Qualified: true, Isolated: true, Ready: true, ObservedAt: c.Now().Add(-peer.MaxOfferTTL)},
	} {
		a.config.Runtime = func(Terms) RuntimeStatus { return bad }
		denied()
	}
	a.config.Runtime = ready
	r, err := a.capacity.Reserve(t.Context(), scheduler.Job{ID: "busy", MemoryBytes: 384 << 20})
	if err != nil {
		t.Fatal(err)
	}
	denied()
	r.Release()
	c.Advance(-time.Millisecond)
	denied()
	c.Advance(2 * time.Millisecond)
	var g sync.WaitGroup
	for range 8 {
		g.Go(func() {
			if _, err := a.Issue(t.Context(), client, nonce); err != nil {
				t.Error(err)
			}
		})
	}
	g.Wait()
	if a.capacity.Stats().ActiveJobs != 0 {
		t.Fatal("hint reserved resources")
	}
	a.capacity.Drain()
	denied()
}
