//go:build darwin || linux

package leases

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"math"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/testkit"
)

// Exercise gate admission with a real signed reservation, SQLite and an
// independently pinned synthetic release. This never runs a guest or signs
// a readiness or retention claim.
func gateFixture(t *testing.T) (*proofGate, peer.Probe, *testkit.Clock) {
	t.Helper()
	ctx := t.Context()
	a, b := freshNode(t), freshNode(t)
	clock := testkit.NewClock(time.Now().Add(-time.Second))
	s := slotFor(a, b, 2, clock.Now())
	raw, err := os.ReadFile("../../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := manifest.ParseYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	review := release.Review{Owner: [32]byte(pub), Agent: s.Agent, Generation: s.Generation,
		Issued: clock.Now().Unix(), Expires: clock.Now().Unix() + 120, Evidence: [32]byte{1}}
	body, err := release.ForReview(ctx, plan, review, []byte("\x00asm\x0d\x00\x01\x00"))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := records.Seal(key, body)
	if err != nil {
		t.Fatal(err)
	}
	s.Release = sha256.Sum256(body)
	pin := release.Pin{Network: s.Network, Owner: review.Owner, Agent: s.Agent, Generation: s.Generation, Digest: s.Release}
	v, err := release.Verify(ctx, plan, pin, signed, clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.db.AuthorizeRelease(ctx, v); err != nil {
		t.Fatal(err)
	}
	cfg := configure(t, b, provider.ProviderOnly, clock.Now, s)
	m := openManager(t, cfg)
	receipt, err := m.Reserve(ctx, a.id.Public(), propose(t, cfg, a, s, 1))
	if err != nil {
		t.Fatal(err)
	}
	p := peer.Probe{Slot: s, Receipt: sha256.Sum256(receipt), Endpoint: [32]byte{2}, Challenge: [32]byte{3}, IssuedMS: clock.Now().UnixMilli()}
	return &proofGate{transfer: &Transfer{manager: m, slot: s, release: v}, seen: make(map[[32]byte]int64)}, p, clock
}

// An invocation of Transfer.guard would advance the committed SQLite lease
// clock and prevent a subsequent read at the previous timestamp.
func assertLeaseClockUnchanged(t *testing.T, g *proofGate, prior int64) {
	t.Helper()
	rows, err := g.transfer.manager.config.Store.HeldLeases(t.Context(), prior)
	if err != nil || len(rows) != 1 {
		t.Fatal("probe touched the durable inventory", err)
	}
}

func TestProofGateRejectedRequestsDoNotAdvanceLeaseClock(t *testing.T) {
	ctx := t.Context()
	g, p, clock := gateFixture(t)
	initial := p.IssuedMS
	clock.Advance(time.Millisecond)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := g.consume(cancelled, p); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, change := range []func(*peer.Probe){
		func(q *peer.Probe) { q.Challenge = [32]byte{} },
		func(q *peer.Probe) { q.Endpoint = [32]byte{} },
		func(q *peer.Probe) { q.Receipt = [32]byte{} },
		func(q *peer.Probe) { q.IssuedMS-- },
		func(q *peer.Probe) { q.IssuedMS = math.MaxInt64 },
		func(q *peer.Probe) { q.IssuedMS = clock.Now().UnixMilli() + 1 },
		func(q *peer.Probe) { q.Slot.Generation++ },
	} {
		bad := p
		change(&bad)
		if err := g.consume(ctx, bad); !errors.Is(err, ErrDenied) {
			t.Fatal("malformed probe", err)
		}
	}
	if g.attempted != 0 {
		t.Fatal("malformed probe consumed cooldown")
	}
	bad := p
	bad.Receipt[0] ^= 1
	if err := g.consume(ctx, bad); !errors.Is(err, ErrDenied) {
		t.Fatal("bad receipt", err)
	}
	attempt := clock.Now().UnixMilli()
	clock.Advance(999 * time.Millisecond)
	for i := range 64 {
		q := p
		q.Challenge[1] = byte(i)
		if err := g.consume(ctx, q); !errors.Is(err, ErrDenied) {
			t.Fatal("burst after bad receipt", err)
		}
	}
	if g.attempted != attempt || g.last != 0 || len(g.seen) != 0 {
		t.Fatal("failed attempt extended cooldown or consumed challenge")
	}
	assertLeaseClockUnchanged(t, g, initial)
	clock.Advance(time.Millisecond)
	if err := g.consume(ctx, p); err != nil {
		t.Fatal("retry after cooldown", err)
	}
	accepted := clock.Now().UnixMilli()
	if g.last != accepted || g.seen[p.Challenge] != p.IssuedMS+15000 {
		t.Fatal("missing challenge history")
	}
	fresh := p
	fresh.Challenge[0]++
	clock.Advance(999 * time.Millisecond)
	if err := g.consume(ctx, fresh); !errors.Is(err, ErrDenied) {
		t.Fatal("start cooldown bypass", err)
	}
	clock.Advance(time.Millisecond)
	if err := g.consume(ctx, p); !errors.Is(err, ErrDenied) {
		t.Fatal("replay outside cooldown", err)
	}
	assertLeaseClockUnchanged(t, g, accepted)
	if err := g.consume(ctx, fresh); err != nil {
		t.Fatal("replay blocked adjacent fresh probe", err)
	}
	if len(g.seen) != 2 {
		t.Fatal("lost prior challenge")
	}
}

func TestProofGateHistoryAndLiveAuthorization(t *testing.T) {
	g, p, clock := gateFixture(t)
	ctx := t.Context()
	for i := range 16 {
		g.seen[[32]byte{byte(i + 1), 1}] = p.IssuedMS + 15000
	}
	clock.Advance(time.Second)
	if err := g.consume(ctx, p); !errors.Is(err, ErrDenied) {
		t.Fatal("history limit", err)
	}
	delete(g.seen, [32]byte{1, 1})
	clock.Advance(9 * time.Second)
	p.Challenge[0]++
	if err := g.consume(ctx, p); !errors.Is(err, ErrDenied) {
		t.Fatal("expired signing interval", err)
	}
	assertLeaseClockUnchanged(t, g, p.IssuedMS)
	clock.Advance(5 * time.Second)
	p.IssuedMS = clock.Now().UnixMilli()
	if err := g.consume(ctx, p); err != nil || len(g.seen) != 1 {
		t.Fatal("history expiry", err)
	}

	db := g.transfer.manager.config.Store
	if err := db.RevokeRelease(ctx, g.transfer.release.Pin()); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Second)
	p.Challenge[0]++
	if err := g.consume(ctx, p); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("skipped durable release check", err)
	}
	failed := clock.Now().UnixMilli()
	clock.Advance(999 * time.Millisecond)
	if err := g.consume(ctx, p); !errors.Is(err, ErrDenied) {
		t.Fatal("failed authorization was not throttled", err)
	}
	if g.last != p.IssuedMS || len(g.seen) != 1 {
		t.Fatal("failed authority consumed challenge")
	}
	assertLeaseClockUnchanged(t, g, failed)
	clock.Advance(time.Millisecond)
	if err := g.consume(ctx, p); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("release authority not rechecked", err)
	}
}
