//go:build darwin || linux

package routing_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

const (
	issued    = 1_800_000_000
	component = "9f7651f28bb3e00ba5853c558673c6e534d615560690e1c47d557c60fb9523eb"
)

func testKey(n byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
}

func pub(n byte) [32]byte { return [32]byte(testKey(n).Public().(ed25519.PublicKey)) }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func canonical(t *testing.T, v any) []byte {
	t.Helper()
	b, err := records.Canonical(v)
	must(t, err)
	return b
}

func seal(t *testing.T, seed byte, raw []byte) []byte {
	t.Helper()
	b, err := records.Seal(testKey(seed), raw)
	must(t, err)
	return b
}

func plan(t *testing.T) manifest.Plan {
	t.Helper()
	yaml, err := os.ReadFile("../../../paper-index.yaml")
	must(t, err)
	p, err := manifest.ParseYAML(yaml)
	must(t, err)
	return p
}

// Use the checked reference component's public commitments. No generated
// executable, stored key, live signer or successful readiness is assumed.
func fixture(t *testing.T, p manifest.Plan, digest string) (release.Verified, routing.Schedule) {
	t.Helper()
	v, s, _ := fixtureWithRelease(t, p, digest)
	return v, s
}

func fixtureWithRelease(t *testing.T, p manifest.Plan, digest string) (release.Verified, routing.Schedule, []byte) {
	t.Helper()
	commitment := func(s string) [32]byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		must(t, err)
		return [32]byte(b)
	}
	normalized, err := p.Canonical()
	must(t, err)
	pin := release.Pin{Network: p.Network.Alias, Owner: pub(1), Agent: sha256.Sum256([]byte("test-agent")), Generation: 1}
	chunks := [][32]byte{
		commitment("8be9f5f16a0c1232495667e9983430b19cc3ea56b0b9172aa22f8f2ba8aac658"),
		commitment("9b698ee10303e93f249a2de63aff4e33a7e95c1ed8eedb4823c7989f80648a26"),
	}
	raw := canonical(t, map[int]any{
		1: "bunker/public-release", 2: 1, 3: pin.Network, 4: pin.Owner, 5: pin.Agent, 6: pin.Generation,
		7: [32]byte{}, 8: sha256.Sum256(normalized), 9: sha256.Sum256([]byte("test-only evidence")),
		10: commitment(digest), 11: 29083, 12: chunks,
		13: commitment("65c9fd960ee021839410dd1ee57d3eb95ac871484fcb3bac636e61e27f77fd67"),
		14: commitment("f9923512e57fc561b6c830cf74fdf3177b01416732f2532d6785f08e2108cc1e"),
		15: p.Name, 16: p.Network.Protocol, 17: p.Network.PublicRoutes, 18: p.Service.Limits,
		19: issued, 20: issued + 60,
	})
	pin.Digest = sha256.Sum256(raw)
	signed := seal(t, 1, raw)
	v, err := release.Verify(t.Context(), p, pin, signed, time.Unix(issued, 0))
	must(t, err)
	s := routing.Schedule{
		Release: pin, Plan: v.PlanDigest(), Deployment: "dep-0123456789abcdef0123456789abcdef",
		IssuedMS: issued*1000 + 101, ExpiresMS: issued*1000 + 58_999,
	}
	for i := 1; i <= 3; i++ {
		l := peer.LeaseSlot{
			Network: pin.Network, Provider: pub(byte(i + 1)), Requester: pub(2), Agent: pin.Agent, Release: pin.Digest,
			Deployment: s.Deployment, Job: fmt.Sprintf("job-%d", i), ID: fmt.Sprintf("lease-%d", i),
			Slot: uint32(i), Generation: pin.Generation, StartsMS: issued * 1000, EndsMS: (issued + 60) * 1000,
			Limits: v.Limits(), WorkerMemoryBytes: 512 << 20, StorageBytes: uint64(v.Size()),
			TrafficBytesPerSecond: 1 << 20, Privacy: "public", Cancellation: peer.ReleaseRule,
		}
		s.Members = append(s.Members, routing.Member{
			Slot: l, Receipt: sha256.Sum256([]byte(l.ID)), Endpoint: sha256.Sum256(l.Provider[:]),
		})
	}
	return v, s, signed
}

// Encode the public wire keys independently, including deliberately invalid
// but owner-signed schedules. A valid signature alone cannot pass admission.
func wire(s routing.Schedule) map[int]any {
	var members []map[int]any
	for _, m := range s.Members {
		members = append(members, map[int]any{1: m.Slot, 2: m.Receipt, 3: m.Endpoint})
	}
	p := s.Release
	return map[int]any{
		1: "bunker/paper-activation", 2: 1, 3: p.Network, 4: p.Owner, 5: p.Agent, 6: p.Generation,
		7: p.Digest, 8: s.Plan, 9: s.Deployment, 10: members, 11: s.IssuedMS, 12: s.ExpiresMS,
	}
}

func signedApproval(t *testing.T, seed byte, body map[int]any) []byte {
	t.Helper()
	return seal(t, seed, canonical(t, map[int]any{1: "bunker/paper-launch-approval", 2: 1, 3: body, 4: sha256.Sum256(canonical(t, body)), 5: [32]byte{99}}))
}

func grant(t *testing.T, v release.Verified, s routing.Schedule) routing.Grant {
	t.Helper()
	raw, err := routing.Payload(v, s)
	must(t, err)
	if !bytes.Equal(raw, canonical(t, wire(s))) {
		t.Fatal("wire keys changed")
	}
	digest := sha256.Sum256(raw)
	g, err := routing.Verify(t.Context(), v, s, digest, signedApproval(t, 1, wire(s)), time.UnixMilli(s.IssuedMS))
	must(t, err)
	if g.Digest() != digest || g.Release() != s.Release || g.ExpiresMS() != s.ExpiresMS ||
		!slices.Equal(g.Members(), s.Members) {
		t.Fatal("grant scope changed")
	}
	return g
}

func reject(t *testing.T, v release.Verified, s routing.Schedule) {
	t.Helper()
	if raw, err := routing.Payload(v, s); !errors.Is(err, routing.ErrInvalid) || len(raw) != 0 {
		t.Fatalf("unexpected proposal %d bytes, %v", len(raw), err)
	}
	raw := canonical(t, wire(s))
	g, err := routing.Verify(t.Context(), v, s, sha256.Sum256(raw), signedApproval(t, 1, wire(s)), time.UnixMilli(s.IssuedMS))
	if !errors.Is(err, routing.ErrInvalid) || g != (routing.Grant{}) {
		t.Fatalf("unexpected grant, %v", err)
	}
}

func TestClosedPlacement(t *testing.T) {
	for name, change := range map[string]func(*manifest.Plan){
		"no-service-grant": func(p *manifest.Plan) { p.Author.RequestableEffects = []string{"propose-release"} },
		"fewer-slots":      func(p *manifest.Plan) { p.Placement.DesiredInstances, p.Placement.LocalIfAvailable = 2, 0 },
		"no-hybrid":        func(p *manifest.Plan) { p.Placement.LocalIfAvailable, p.Placement.RemoteIfAvailable = 0, 3 },
		"extra-slot":       func(p *manifest.Plan) { p.Placement.DesiredInstances, p.Placement.RemoteIfAvailable = 4, 3 },
		"less-retention":   func(p *manifest.Plan) { p.Placement.RemoteStorageCopies = 1 },
		"weaker-launch":    func(p *manifest.Plan) { p.Placement.MinimumReady = 1 },
		"other-launch":     func(p *manifest.Plan) { p.Placement.MinimumReady = 3 },
	} {
		t.Run(name, func(t *testing.T) {
			p := plan(t)
			change(&p)
			v, s := fixture(t, p, component)
			reject(t, v, s)
		})
	}
	v, s := fixture(t, plan(t), strings.Repeat("12", 32))
	reject(t, v, s)
	reject(t, release.Verified{}, s)
}

func TestCanServeMaximumExchange(t *testing.T) {
	v, s := fixture(t, plan(t), component)
	s.Members[1].Slot.TrafficBytesPerSecond = 262144 + 65536 + 337
	grant(t, v, s)
	s.Members[1].Slot.TrafficBytesPerSecond--
	reject(t, v, s)
}

func TestClosedSchedule(t *testing.T) {
	v, base := fixture(t, plan(t), component)
	for name, change := range map[string]func(*routing.Schedule){
		"missing":            func(s *routing.Schedule) { s.Members = nil },
		"two":                func(s *routing.Schedule) { s.Members = s.Members[:2] },
		"four":               func(s *routing.Schedule) { s.Members = append(s.Members, s.Members[0]) },
		"out-of-order":       func(s *routing.Schedule) { s.Members[1], s.Members[2] = s.Members[2], s.Members[1] },
		"missing-slot":       func(s *routing.Schedule) { s.Members[2].Slot.Slot = 4 },
		"duplicate-slot":     func(s *routing.Schedule) { s.Members[2].Slot.Slot = 2 },
		"no-local":           func(s *routing.Schedule) { s.Members[0].Slot.Provider = pub(5) },
		"second-local":       func(s *routing.Schedule) { s.Members[2].Slot.Provider = pub(2) },
		"same-remote":        func(s *routing.Schedule) { s.Members[2].Slot.Provider = pub(3) },
		"owner-on-provider":  func(s *routing.Schedule) { s.Members[2].Slot.Provider = pub(1) },
		"other-requester":    func(s *routing.Schedule) { s.Members[1].Slot.Requester = pub(5) },
		"bad-provider":       func(s *routing.Schedule) { s.Members[1].Slot.Provider = [32]byte{} },
		"duplicate-lease":    func(s *routing.Schedule) { s.Members[2].Slot.ID = s.Members[1].Slot.ID },
		"duplicate-job":      func(s *routing.Schedule) { s.Members[2].Slot.Job = s.Members[1].Slot.Job },
		"duplicate-receipt":  func(s *routing.Schedule) { s.Members[2].Receipt = s.Members[0].Receipt },
		"duplicate-endpoint": func(s *routing.Schedule) { s.Members[2].Endpoint = s.Members[1].Endpoint },
		"zero-endpoint":      func(s *routing.Schedule) { s.Members[1].Endpoint = [32]byte{} },
		"zero-receipt":       func(s *routing.Schedule) { s.Members[0].Receipt = [32]byte{} },
		"deployment":         func(s *routing.Schedule) { s.Deployment = "dep-" + strings.Repeat("a", 32) },
		"malformed-deployment": func(s *routing.Schedule) {
			s.Deployment = "other"
			for i := range s.Members {
				s.Members[i].Slot.Deployment = s.Deployment
			}
		},
		"plan":             func(s *routing.Schedule) { s.Plan[0]++ },
		"network":          func(s *routing.Schedule) { s.Members[1].Slot.Network = "other" },
		"agent":            func(s *routing.Schedule) { s.Members[1].Slot.Agent[0]++ },
		"generation":       func(s *routing.Schedule) { s.Members[1].Slot.Generation++ },
		"release":          func(s *routing.Schedule) { s.Members[1].Slot.Release[0]++ },
		"release-pin":      func(s *routing.Schedule) { s.Release.Digest[0]++ },
		"owner-pin":        func(s *routing.Schedule) { s.Release.Owner = pub(5) },
		"stale-pin":        func(s *routing.Schedule) { s.Release.Generation++ },
		"other-limit":      func(s *routing.Schedule) { s.Members[1].Slot.Limits.ReplyBytes-- },
		"worker-memory":    func(s *routing.Schedule) { s.Members[1].Slot.WorkerMemoryBytes-- },
		"storage":          func(s *routing.Schedule) { s.Members[1].Slot.StorageBytes-- },
		"zero-traffic":     func(s *routing.Schedule) { s.Members[1].Slot.TrafficBytesPerSecond = 0 },
		"privacy":          func(s *routing.Schedule) { s.Members[2].Slot.Privacy = "private" },
		"charge":           func(s *routing.Schedule) { s.Members[0].Slot.MaxSpendMicrounits++ },
		"cancellation":     func(s *routing.Schedule) { s.Members[0].Slot.Cancellation = "" },
		"early-slot":       func(s *routing.Schedule) { s.Members[2].Slot.StartsMS-- },
		"late-slot":        func(s *routing.Schedule) { s.Members[1].Slot.EndsMS++ },
		"future-slot":      func(s *routing.Schedule) { s.Members[0].Slot.StartsMS = s.IssuedMS + 1 },
		"short-slot":       func(s *routing.Schedule) { s.Members[1].Slot.EndsMS = s.ExpiresMS - 1 },
		"early-activation": func(s *routing.Schedule) { s.IssuedMS = issued*1000 - 1 },
		"late-activation":  func(s *routing.Schedule) { s.ExpiresMS = (issued+60)*1000 + 1 },
		"empty-window":     func(s *routing.Schedule) { s.ExpiresMS = s.IssuedMS },
		"reversed":         func(s *routing.Schedule) { s.IssuedMS = s.ExpiresMS + 1 },
		"overflow":         func(s *routing.Schedule) { s.IssuedMS, s.ExpiresMS = math.MinInt64, math.MaxInt64 },
	} {
		t.Run(name, func(t *testing.T) {
			s := base
			s.Members = slices.Clone(base.Members)
			change(&s)
			reject(t, v, s)
		})
	}
}

func TestAuthorizationAndExpiration(t *testing.T) {
	v, s := fixture(t, plan(t), component)
	raw := canonical(t, wire(s))
	expected := sha256.Sum256(raw)
	envelope := signedApproval(t, 1, wire(s))
	start, end := time.UnixMilli(s.IssuedMS), time.UnixMilli(s.ExpiresMS)
	deny := func(pin [32]byte, b []byte, now time.Time) {
		t.Helper()
		g, err := routing.Verify(t.Context(), v, s, pin, b, now)
		if !errors.Is(err, routing.ErrInvalid) || g != (routing.Grant{}) {
			t.Fatalf("unexpected authorization, %v", err)
		}
	}
	deny([32]byte{}, envelope, start)
	deny(sha256.Sum256(envelope), envelope, start)
	deny(expected, signedApproval(t, 2, wire(s)), start)
	deny(expected, raw, start)
	deny(expected, seal(t, 1, raw), start)
	for k, x := range map[int]any{1: "bunker/public-release", 2: 2, 3: raw, 4: [32]byte{1}, 5: [32]byte{}, 6: 1} {
		a := map[int]any{1: "bunker/paper-launch-approval", 2: 1, 3: wire(s), 4: expected, 5: [32]byte{99}}
		a[k] = x
		deny(expected, seal(t, 1, canonical(t, a)), start)
	}
	if replay, err := routing.Recover(t.Context(), v, expected, envelope, start); err != nil || replay != grant(t, v, s) {
		t.Fatal("restore", err)
	}
	deny(expected, nil, start)
	deny(expected, make([]byte, routing.MaxEnvelope+1), start)
	deny(expected, envelope[:len(envelope)-1], start)
	deny(expected, append(bytes.Clone(envelope), 0), start)
	tampered := bytes.Clone(envelope)
	tampered[len(tampered)-1] ^= 1
	deny(expected, tampered, start)
	for k, value := range map[int]any{1: "bunker/public-release", 2: 2, 13: false} {
		bad := wire(s)
		bad[k] = value
		deny(expected, signedApproval(t, 1, bad), start)
	}
	for _, now := range []time.Time{start.Add(-time.Nanosecond), end, time.Unix(issued+60, 0), time.UnixMilli(math.MaxInt64), time.Time{}} {
		deny(expected, envelope, now)
	}
	// A second valid signed schedule does not supersede the pin.
	other := s
	other.ExpiresMS--

	deny(expected, signedApproval(t, 1, wire(other)), start)
	if _, err := routing.Verify(t.Context(), v, other, expected, signedApproval(t, 1, wire(other)), start); !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("unapproved replacement", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if g, err := routing.Verify(ctx, v, s, expected, envelope, start); !errors.Is(err, context.Canceled) || g != (routing.Grant{}) {
		t.Fatal("canceled", err)
	}
	g := grant(t, v, s)
	if last, err := routing.Verify(t.Context(), v, s, expected, envelope, end.Add(-time.Nanosecond)); err != nil || last != g {
		t.Fatal("last instant", err)
	}
	for _, m := range s.Members {
		must(t, g.Check(m, start))
		must(t, g.Check(m, end.Add(-time.Nanosecond)))
		if g.Check(m, end) == nil || g.Check(m, start.Add(-time.Nanosecond)) == nil || (routing.Grant{}).Check(m, start) == nil {
			t.Fatal("out-of-window or empty grant")
		}
	}
}

func TestImmutableGrantAndExactMembership(t *testing.T) {
	v, s := fixture(t, plan(t), component)
	s.IssuedMS, s.ExpiresMS = s.Members[0].Slot.StartsMS, s.Members[0].Slot.EndsMS
	g := grant(t, v, s)
	m, now := s.Members[1], time.UnixMilli(s.IssuedMS)
	s.Members[1].Slot.ID = "different"
	if g.Check(s.Members[1], now) == nil {
		t.Fatal("proposal mutation affected grant")
	}
	for _, mutate := range []func(*routing.Member){
		func(m *routing.Member) { m.Receipt[0]++ },
		func(m *routing.Member) { m.Endpoint[0]++ },
		func(m *routing.Member) { m.Slot.StorageBytes++ },
		func(m *routing.Member) { m.Slot.EndsMS-- },
		func(m *routing.Member) { m.Slot.Provider = pub(6) },
		func(m *routing.Member) { m.Slot.Slot = math.MaxUint32 },
	} {
		changed := m
		mutate(&changed)
		if !errors.Is(g.Check(changed, now), routing.ErrInvalid) {
			t.Fatal("accepted changed member")
		}
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			members := g.Members()
			members[1].Slot.Provider = [32]byte{}
			if g.Check(m, now) != nil || g.Members()[1] != m {
				t.Error("mutable grant")
			}
		})
	}
	wg.Wait()
	if (routing.Grant{}).Members() != nil {
		t.Fatal("empty grant exposed members")
	}
}

func TestLiteralResolution(t *testing.T) {
	v, s := fixture(t, plan(t), component)
	g := grant(t, v, s)
	now := time.UnixMilli(s.IssuedMS)
	agent, digest := hex.EncodeToString(s.Release.Agent[:]), hex.EncodeToString(s.Release.Digest[:])
	host := "bunker://" + agent
	name := host + "/paper-index"
	pinned := name + "@" + digest
	deny := func(uri string, g routing.Grant, now time.Time) {
		t.Helper()
		if p, err := routing.Resolve(uri, g, now); !errors.Is(err, routing.ErrInvalid) || p != (release.Pin{}) {
			t.Fatalf("unexpected resolution of %.150q, %v", uri, err)
		}
	}
	for _, uri := range []string{name, pinned} {
		pin, err := routing.Resolve(uri, g, now)
		if err != nil || pin != s.Release {
			t.Fatal("literal resolution", err)
		}
		deny(uri, routing.Grant{}, now)
		deny(uri, g, now.Add(-time.Nanosecond))
		deny(uri, g, time.UnixMilli(s.ExpiresMS))
	}
	for _, uri := range []string{
		"", host, "bunker://" + strings.ToUpper(agent) + "/paper-index", "Bunker://" + agent + "/paper-index",
		"bunker://user@" + agent + "/paper-index", host + ":443/paper-index", host + "/Paper-index", host + "/%70aper-index",
		host + "/../paper-index", host + "//paper-index", name + "/", name + "/../control", name + "/%2e%2e/control",
		name + "?release=" + digest, name + "#fragment", name + "@", name + "@" + strings.ToUpper(digest),
		name + "@" + strings.Repeat("0", 64), pinned + "?x", pinned + "@" + digest, pinned + "\x00", name + "\n",
		name + "／..", "https://" + agent + "/paper-index", name + strings.Repeat("a", 1<<20),
	} {
		deny(uri, g, now)
	}
}
