//go:build darwin || linux

package routing_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

const cutMS = issued*1000 + 30_000

func handoverFixture(t *testing.T) (release.Verified, routing.Schedule, []byte) {
	t.Helper()
	v, s, signed := fixtureWithRelease(t, plan(t), component)
	d := s.Members[0]
	s.Members[0].Slot.EndsMS = cutMS
	d.Slot.StartsMS, d.Slot.Provider = cutMS, pub(5)
	d.Slot.Job, d.Slot.ID = "job-4", "lease-4"
	d.Receipt, d.Endpoint = sha256.Sum256([]byte(d.Slot.ID)), sha256.Sum256(d.Slot.Provider[:])
	s.Members = append(s.Members, d)
	return v, s, signed
}

func handoverWire(s routing.Schedule) map[int]any {
	body := wire(s)
	body[2] = 2
	return body
}

func handoverEnvelope(t *testing.T, body map[int]any, evidence [32]byte) ([32]byte, map[int]any) {
	t.Helper()
	digest := sha256.Sum256(canonical(t, body))
	return digest, map[int]any{1: "bunker/paper-launch-approval", 2: 2, 3: body, 4: digest, 5: evidence}
}

func handoverApproval(t *testing.T, s routing.Schedule) ([32]byte, []byte) {
	t.Helper()
	digest, envelope := handoverEnvelope(t, handoverWire(s), [32]byte{99})
	return digest, seal(t, 1, canonical(t, envelope))
}

func requireNoGrant(t *testing.T, got routing.Grant, err, errorKind error) {
	t.Helper()
	if !errors.Is(err, errorKind) || got != (routing.Grant{}) {
		t.Fatalf("unexpected grant %x, error %v (want %v)", got.Digest(), err, errorKind)
	}
}

func TestHandoverClockBoundaries(t *testing.T) {
	v, s, _ := handoverFixture(t)
	digest, signed := handoverApproval(t, s)
	start, cut, end := time.UnixMilli(s.IssuedMS), time.UnixMilli(cutMS), time.UnixMilli(s.ExpiresMS)
	uri := "bunker://" + hex.EncodeToString(s.Release.Agent[:]) + "/paper-index"
	for _, skew := range []time.Duration{0, time.Nanosecond, 250 * time.Millisecond} {
		t.Run(skew.String(), func(t *testing.T) {
			g, err := routing.RecoverWithSkew(t.Context(), v, digest, signed, start.Add(skew), skew)
			must(t, err)
			if g.Uncertainty() != skew || g.IssuedMS() != s.IssuedMS || g.ExpiresMS() != s.ExpiresMS || g.Release() != s.Release || g.Digest() != digest || !slices.Equal(g.Members(), s.Members) {
				t.Fatal("grant scope changed")
			}
			got := g.Members()
			clear(got)
			if !slices.Equal(g.Members(), s.Members) {
				t.Fatal("mutable grant")
			}
			check := func(now time.Time, valid, a, d bool) {
				t.Helper()
				recovered, err := routing.RecoverWithSkew(t.Context(), v, digest, signed, now, skew)
				if valid {
					must(t, err)
					if recovered != g {
						t.Fatal("recovery changed grant")
					}
				} else {
					requireNoGrant(t, recovered, err, routing.ErrInvalid)
				}
				_, err = routing.Resolve(uri, g, now)
				if g.ValidAt(now) != valid || (err == nil) != valid {
					t.Fatalf("scope at %v want valid=%t", now, valid)
				}
				for i, want := range []bool{a, valid, valid, d} {
					if err := g.Check(s.Members[i], now); (err == nil) != want {
						t.Fatalf("member %d at %v want active=%t, got %v", i, now, want, err)
					}
				}
				for _, source := range s.Members[1:3] {
					if err := g.CheckPrefetch(source, s.Members[3], now); (err == nil) != valid {
						t.Fatalf("prefetch at %v want allowed=%t, got %v", now, valid, err)
					}
				}
			}
			check(start.Add(skew-1), false, false, false)
			check(start.Add(skew), true, true, false)
			check(cut.Add(-skew-1), true, true, false)
			if skew > 0 {
				check(cut.Add(-skew), true, false, false)
				check(cut, true, false, false)
				check(cut.Add(skew-1), true, false, false)
			}
			check(cut.Add(skew), true, false, true)
			check(end.Add(-skew-1), true, false, true)
			check(end.Add(-skew), false, false, false)
		})
	}
}

func TestHandoverExactPrefetchMembers(t *testing.T) {
	v, s, _ := handoverFixture(t)
	digest, signed := handoverApproval(t, s)
	now := time.UnixMilli(launchMS)
	g, err := routing.RecoverWithSkew(t.Context(), v, digest, signed, now, 0)
	must(t, err)
	b, d := s.Members[1], s.Members[3]
	deny := func(source, target routing.Member) {
		t.Helper()
		if err := g.CheckPrefetch(source, target, now); !errors.Is(err, routing.ErrInvalid) {
			t.Fatal("unauthorized prefetch", err)
		}
	}
	for i, m := range s.Members {
		if i != 3 {
			deny(b, m)
		}
		if i != 1 && i != 2 {
			deny(m, d)
		}
	}
	for _, change := range []func(*routing.Member){
		func(m *routing.Member) { m.Receipt[0] ^= 1 },
		func(m *routing.Member) { m.Endpoint[0] ^= 1 },
		func(m *routing.Member) { m.Slot.Provider = pub(6) },
		func(m *routing.Member) { m.Slot.Requester = pub(7) },
		func(m *routing.Member) { m.Slot.ID = "lease-new" },
		func(m *routing.Member) { m.Slot.Job = "job-new" },
		func(m *routing.Member) { m.Slot.StartsMS++ },
		func(m *routing.Member) { m.Slot.EndsMS-- },
	} {
		x, y := b, d
		change(&x)
		change(&y)
		deny(x, d)
		deny(b, y)
		if g.Check(x, now) == nil || g.Check(y, time.UnixMilli(cutMS+1000)) == nil {
			t.Fatal("changed member served")
		}
	}
}

func handoverSelection(s routing.Schedule) [4]routing.SelectionMember {
	var members [4]routing.SelectionMember
	for i, m := range s.Members {
		members[i] = routing.SelectionMember{Slot: m.Slot, Endpoint: m.Endpoint}
	}
	return members
}

func TestHandoverSelection(t *testing.T) {
	v, s, _ := handoverFixture(t)
	members := handoverSelection(s)
	pin, err := routing.SelectHandover(v, s.Deployment, members)
	must(t, err)
	body := handoverWire(s)
	var entries [4]map[int]any
	for i, m := range members {
		entries[i] = map[int]any{1: m.Slot, 2: m.Endpoint}
	}
	body[1], body[10] = "bunker/paper-selection", entries
	delete(body, 11)
	delete(body, 12)
	if pin != sha256.Sum256(canonical(t, body)) || !routing.MatchesHandoverSelection(pin, s.Release, s.Plan, s.Deployment, members) {
		t.Fatal("selection wire changed")
	}
	prior := [3]routing.SelectionMember(members[:3])
	fixed, err := routing.SelectPlacement(v, s.Deployment, prior)
	must(t, err)
	if fixed == pin || routing.MatchesSelection(pin, s.Release, s.Plan, s.Deployment, prior) ||
		routing.MatchesHandoverSelection(fixed, s.Release, s.Plan, s.Deployment, members) {
		t.Fatal("handover aliases fixed selection")
	}
	members[3].Endpoint[0] ^= 1
	changed, err := routing.SelectHandover(v, s.Deployment, members)
	must(t, err)
	if pin == changed || routing.MatchesHandoverSelection(pin, s.Release, s.Plan, s.Deployment, members) {
		t.Fatal("standby listener omitted from selection")
	}
}

func TestHandoverInvalidSelection(t *testing.T) {
	v, base, _ := handoverFixture(t)
	for name, change := range map[string]func([]routing.Member){
		"gap":                func(m []routing.Member) { m[3].Slot.StartsMS++ },
		"overlap":            func(m []routing.Member) { m[3].Slot.StartsMS-- },
		"no coverage B":      func(m []routing.Member) { m[1].Slot.EndsMS = cutMS },
		"no coverage C":      func(m []routing.Member) { m[2].Slot.StartsMS = cutMS },
		"release overrun":    func(m []routing.Member) { m[3].Slot.EndsMS++ },
		"plan overrun":       func(m []routing.Member) { m[3].Slot.EndsMS = issued*1000 + 28_800_001 },
		"slot":               func(m []routing.Member) { m[3].Slot.Slot = 4 },
		"requester":          func(m []routing.Member) { m[3].Slot.Requester = pub(6) },
		"local":              func(m []routing.Member) { m[3].Slot.Provider = m[0].Slot.Provider },
		"duplicate":          func(m []routing.Member) { m[3].Slot.Provider = m[2].Slot.Provider },
		"owner":              func(m []routing.Member) { m[3].Slot.Provider = base.Release.Owner },
		"endpoint missing":   func(m []routing.Member) { m[3].Endpoint = [32]byte{} },
		"endpoint duplicate": func(m []routing.Member) { m[3].Endpoint = m[1].Endpoint },
		"ID":                 func(m []routing.Member) { m[3].Slot.ID = m[0].Slot.ID },
		"job":                func(m []routing.Member) { m[3].Slot.Job = m[2].Slot.Job },
		"network":            func(m []routing.Member) { m[3].Slot.Network = "other" },
		"agent":              func(m []routing.Member) { m[3].Slot.Agent[0] ^= 1 },
		"generation":         func(m []routing.Member) { m[3].Slot.Generation++ },
		"release":            func(m []routing.Member) { m[3].Slot.Release[0] ^= 1 },
		"deployment":         func(m []routing.Member) { m[3].Slot.Deployment = "dep-11111111111111111111111111111111" },
		"memory":             func(m []routing.Member) { m[3].Slot.WorkerMemoryBytes-- },
		"storage":            func(m []routing.Member) { m[3].Slot.StorageBytes-- },
		"traffic":            func(m []routing.Member) { m[3].Slot.TrafficBytesPerSecond = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			s := base
			s.Members = slices.Clone(base.Members)
			change(s.Members)
			if pin, err := routing.SelectHandover(v, s.Deployment, handoverSelection(s)); !errors.Is(err, routing.ErrInvalid) || pin != [32]byte{} {
				t.Fatal("invalid selection accepted", err)
			}
			members := handoverSelection(s)
			body := handoverWire(s)
			body[1], body[10] = "bunker/paper-selection", members
			delete(body, 11)
			delete(body, 12)
			// A stored selection has only the release digest. A one-millisecond
			// overrun of the actual release requires checking its signed body.
			if routing.MatchesHandoverSelection(sha256.Sum256(canonical(t, body)), s.Release, s.Plan, s.Deployment, members) != (name == "release overrun") {
				t.Fatal("unexpected selection check with a matching digest")
			}
			digest, signed := handoverApproval(t, s)
			if _, err := routing.RestoreHandoverProposal(v, digest, canonical(t, handoverWire(s)), time.UnixMilli(launchMS)); !errors.Is(err, routing.ErrInvalid) {
				t.Fatal("invalid selection restored against signed release", err)
			}
			g, err := routing.RecoverWithSkew(t.Context(), v, digest, signed, time.UnixMilli(launchMS), 0)
			requireNoGrant(t, g, err, routing.ErrInvalid)
		})
	}
}

func TestHandoverInvalidSchedule(t *testing.T) {
	v, base, _ := handoverFixture(t)
	for name, change := range map[string]func(*routing.Schedule){
		"empty":                func(s *routing.Schedule) { s.Members = nil },
		"missing standby":      func(s *routing.Schedule) { s.Members = s.Members[:3]; s.ExpiresMS = cutMS },
		"extra member":         func(s *routing.Schedule) { s.Members = append(s.Members, s.Members[3]) },
		"receipt missing":      func(s *routing.Schedule) { s.Members[3].Receipt = [32]byte{} },
		"receipt duplicate":    func(s *routing.Schedule) { s.Members[3].Receipt = s.Members[0].Receipt },
		"outside common start": func(s *routing.Schedule) { s.Members[1].Slot.StartsMS = s.IssuedMS + 1 },
		"issued at handover":   func(s *routing.Schedule) { s.IssuedMS = cutMS },
		"expires at handover":  func(s *routing.Schedule) { s.ExpiresMS = cutMS },
		"expires after B":      func(s *routing.Schedule) { s.Members[1].Slot.EndsMS = s.ExpiresMS - 1 },
		"expires after D":      func(s *routing.Schedule) { s.Members[3].Slot.EndsMS = s.ExpiresMS - 1 },
		"wrong plan":           func(s *routing.Schedule) { s.Plan[0] ^= 1 },
		"wrong owner":          func(s *routing.Schedule) { s.Release.Owner = pub(6) },
		"wrong release":        func(s *routing.Schedule) { s.Release.Digest[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			s := base
			s.Members = slices.Clone(base.Members)
			change(&s)
			digest, signed := handoverApproval(t, s)
			g, err := routing.RecoverWithSkew(t.Context(), v, digest, signed, time.UnixMilli(s.IssuedMS), 0)
			requireNoGrant(t, g, err, routing.ErrInvalid)
		})
	}
}

func TestHandoverApprovalValidation(t *testing.T) {
	v, s, _ := handoverFixture(t)
	digest, signed := handoverApproval(t, s)
	now := time.UnixMilli(launchMS)
	reject := func(pin [32]byte, b []byte, skew time.Duration) {
		t.Helper()
		g, err := routing.RecoverWithSkew(t.Context(), v, pin, b, now, skew)
		requireNoGrant(t, g, err, routing.ErrInvalid)
	}
	reject([32]byte{}, signed, 0)
	reject([32]byte{9}, signed, 0)
	reject(digest, signed, -1)
	reject(digest, signed, 24*time.Hour+1)
	for _, bad := range [][]byte{nil, signed[:len(signed)-1], append(slices.Clone(signed), 0), make([]byte, routing.MaxEnvelope+1)} {
		reject(digest, bad, 0)
	}
	_, env := handoverEnvelope(t, handoverWire(s), [32]byte{99})
	reject(digest, seal(t, 6, canonical(t, env)), 0)
	for k, x := range map[int]any{1: "bunker/paper-launch", 2: 1, 4: [32]byte{25}, 5: [32]byte{}} {
		_, env := handoverEnvelope(t, handoverWire(s), [32]byte{99})
		env[k] = x
		raw := seal(t, 1, canonical(t, env))
		reject(digest, raw, 0)
		if k == 4 {
			reject(x.([32]byte), raw, 0)
		}
	}
	for k, x := range map[int]any{1: "bunker/paper-selection", 2: 1} {
		body := handoverWire(s)
		body[k] = x
		pin, env := handoverEnvelope(t, body, [32]byte{99})
		reject(pin, seal(t, 1, canonical(t, env)), 0)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	g, err := routing.RecoverWithSkew(ctx, v, digest, signed, now, 0)
	requireNoGrant(t, g, err, context.Canceled)
	g, err = routing.Recover(t.Context(), v, digest, signed, now)
	requireNoGrant(t, g, err, routing.ErrInvalid)
	g, err = routing.Verify(t.Context(), v, s, digest, signed, now)
	requireNoGrant(t, g, err, routing.ErrInvalid)
	if _, err := routing.Payload(v, s); !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("fixed proposal accepted handover", err)
	}
}

func TestHandoverLegacyClock(t *testing.T) {
	v, s := fixture(t, plan(t), component)
	body := wire(s)
	digest, signed := sha256.Sum256(canonical(t, body)), signedApproval(t, 1, body)
	const skew = time.Second
	start, end := time.UnixMilli(s.IssuedMS).Add(skew), time.UnixMilli(s.ExpiresMS).Add(-skew)
	g, err := routing.RecoverWithSkew(t.Context(), v, digest, signed, start, skew)
	must(t, err)
	if g.Uncertainty() != skew || !slices.Equal(g.Members(), s.Members) || !g.ValidAt(end.Add(-1)) || g.CheckPrefetch(s.Members[1], s.Members[0], start) == nil {
		t.Fatal("legacy scope changed")
	}
	for _, now := range []time.Time{start.Add(-1), end} {
		if g.ValidAt(now) || g.Check(s.Members[0], now) == nil {
			t.Fatal("legacy clock accepted")
		}
		got, err := routing.RecoverWithSkew(t.Context(), v, digest, signed, now, skew)
		requireNoGrant(t, got, err, routing.ErrInvalid)
	}
}

// Build all four reservations independently of the routing decoder. Only the
// two full-window replicas supply readiness and retention evidence. The
// standby must contribute its signed acceptance, never a third ready claim.
func handoverEvidence(t *testing.T, v release.Verified, s *routing.Schedule, approval []byte) ([4]routing.LeaseEvidence, [3]routing.Claims, []byte) {
	t.Helper()
	var leases [4]routing.LeaseEvidence
	var claims [3]routing.Claims
	var evidence [4]map[int]any
	for i, m := range s.Members {
		l := m.Slot
		provider := byte(i + 2)
		nonce := [32]byte{byte(i + 30)}
		o := peer.ResourceOffer{
			Network: l.Network, Provider: l.Provider, Requester: l.Requester, Nonce: nonce,
			IssuedMS: issued * 1000, ExpiresMS: issued*1000 + 15_000,
			Capacity:  peer.OfferCapacity{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: l.StorageBytes, TrafficBytesPerSecond: l.TrafficBytesPerSecond},
			Terms:     peer.OfferTerms{Limits: l.Limits, WorkerMemoryBytes: l.WorkerMemoryBytes, RetentionSeconds: 60},
			Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
		}
		offer := seal(t, provider, canonical(t, map[int]any{1: "bunker/provider-offer", 2: 1, 3: o}))
		proposal := seal(t, 2, canonical(t, map[int]any{1: "bunker/lease-request", 2: 1, 3: l, 4: sha256.Sum256(offer), 5: offer, 6: nonce}))
		receipt := seal(t, provider, canonical(t, map[int]any{
			1: "bunker/lease-acceptance", 2: 1, 3: l.Network, 4: l.Provider, 5: l.Requester, 6: l.ID, 7: sha256.Sum256(proposal), 8: acceptMS,
		}))
		leases[i] = routing.LeaseEvidence{Proposal: proposal, Receipt: receipt}
		s.Members[i].Receipt = sha256.Sum256(receipt)
		evidence[i] = map[int]any{1: proposal, 2: receipt, 3: []byte{}, 4: []byte{}}
		if i == 0 || i == 3 {
			continue
		}
		claim := func(kind string, nonce byte) routing.Observation {
			p := peer.Probe{Slot: l, Receipt: s.Members[i].Receipt, Endpoint: m.Endpoint, Challenge: [32]byte{nonce}, IssuedMS: probeMS}
			body := map[int]any{
				1: "bunker/paper-" + kind, 2: 1, 3: sha256.Sum256(canonical(t, l)), 4: p.Receipt, 5: m.Endpoint,
				6: p.Challenge, 7: l.Requester, 8: l.Provider, 9: l.Release, 10: probeMS, 11: probeMS + 15_000,
			}
			if kind == "readiness" {
				body[12] = []byte("p002\np003")
			} else {
				body[12], body[13], body[14] = v.Component(), v.Size(), l.EndsMS
			}
			return routing.Observation{Probe: p, Signed: seal(t, provider, canonical(t, body))}
		}
		claims[i] = routing.Claims{Ready: claim("readiness", provider), Retained: claim("retention", provider+10)}
		evidence[i][3], evidence[i][4] = claims[i].Ready.Signed, claims[i].Retained.Signed
	}
	packet := canonical(t, map[int]any{1: "bunker/paper-launch", 2: 2, 3: approval, 4: canonical(t, handoverWire(*s)), 5: evidence})
	return leases, claims, packet
}

func TestHandoverReview(t *testing.T) {
	t.Run("handover first", func(t *testing.T) { checkHandoverReview(t, cutMS) })
	t.Run("proof expiry first", func(t *testing.T) { checkHandoverReview(t, cutMS+15_000) })
}

func checkHandoverReview(t *testing.T, cut int64) {
	t.Helper()
	v, s, approval := handoverFixture(t)
	s.IssuedMS = launchMS
	s.Members[0].Slot.EndsMS, s.Members[3].Slot.StartsMS = cut, cut
	deadline := min(cut, probeMS+15_000)
	leases, claims, packet := handoverEvidence(t, v, &s, approval)
	digest, env := handoverEnvelope(t, handoverWire(s), sha256.Sum256(packet))
	signed := seal(t, 1, canonical(t, env))
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.UnixMilli(launchMS + 1000)))
		r, err := routing.ReviewHandover(t.Context(), v, approval, s, leases, claims)
		must(t, err)
		if r.Digest() != digest || r.ValidUntilMS() != deadline || r.PlanDigest() != v.PlanDigest() ||
			!r.Fresh(time.Now()) || r.Fresh(time.Now().Add(-1)) || !slices.Equal(r.Packet(), packet) {
			t.Fatal("launch commitments changed")
		}
		selection, err := routing.SelectHandover(v, s.Deployment, handoverSelection(s))
		must(t, err)
		inspect := func() (routing.LaunchSummary, error) {
			return routing.InspectHandoverPacket(packet, s.Deployment, selection, digest, time.Now())
		}
		summary, err := inspect()
		must(t, err)
		if summary != (routing.LaunchSummary{Ready: 2, Retained: 2, ValidUntilMS: deadline}) {
			t.Fatal("standby counted or wrong inspection deadline", summary)
		}
		for range 2 {
			proposed, raw, err := r.Proposal()
			must(t, err)
			if !slices.Equal(proposed.Members, s.Members) || !slices.Equal(raw, canonical(t, handoverWire(s))) {
				t.Fatal("journal proposal mismatch")
			}
			clear(proposed.Members)
			clear(raw)
		}
		for i, status := range r.Copies() {
			want := routing.CopyStatus{Provider: s.Members[i].Slot.Provider}
			if i > 0 {
				want.ReadyUntilMS, want.RetentionProofUntilMS = probeMS+15_000, probeMS+15_000
				want.RetainedUntilMS = s.Members[i].Slot.EndsMS
			}
			if status != want {
				t.Fatalf("incorrect initial claim %d", i)
			}
		}
		clear(r.Packet())
		g, err := r.Approval(t.Context(), digest, signed, time.Millisecond)
		must(t, err)
		if g.Uncertainty() != time.Millisecond || !slices.Equal(g.Members(), s.Members) {
			t.Fatal("approved grant changed")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		got, err := r.Approval(ctx, digest, signed, 0)
		requireNoGrant(t, got, err, context.Canceled)
		if _, err := routing.ReviewHandover(ctx, v, approval, s, leases, claims); !errors.Is(err, context.Canceled) {
			t.Fatal("canceled review", err)
		}
		_, wrongEvidence := handoverApproval(t, s)
		got, err = r.Approval(t.Context(), digest, wrongEvidence, 0)
		requireNoGrant(t, got, err, routing.ErrInvalid)
		got, err = r.Approval(t.Context(), [32]byte{1}, signed, 0)
		requireNoGrant(t, got, err, routing.ErrInvalid)
		deny := func(l [4]routing.LeaseEvidence, c [3]routing.Claims) {
			t.Helper()
			invalid, err := routing.ReviewHandover(t.Context(), v, approval, s, l, c)
			if !errors.Is(err, routing.ErrInvalid) || invalid.Digest() != [32]byte{} || len(invalid.Packet()) != 0 {
				t.Fatal("invalid review accepted", err)
			}
		}
		bad := leases
		bad[3].Receipt = nil
		deny(bad, claims)
		bad[3] = leases[1]
		deny(bad, claims)
		s.Members[3].Receipt[0] ^= 1
		deny(leases, claims)
		s.Members[3].Receipt[0] ^= 1
		partial := claims
		partial[1].Ready = routing.Observation{}
		deny(leases, partial)
		partial = claims
		partial[2].Retained = routing.Observation{}
		deny(leases, partial)
		time.Sleep(time.Until(time.UnixMilli(deadline).Add(-time.Millisecond)))
		got, err = r.Approval(t.Context(), digest, signed, time.Millisecond)
		requireNoGrant(t, got, err, routing.ErrInvalid)
		_, err = r.Approval(t.Context(), digest, signed, time.Millisecond-1)
		must(t, err)
		time.Sleep(time.Millisecond)
		deny(leases, claims)
		if _, raw, err := r.Proposal(); !errors.Is(err, routing.ErrInvalid) || raw != nil || r.Fresh(time.Now()) {
			t.Fatal("proposal created after deadline", err)
		}
		if got, err := inspect(); !errors.Is(err, routing.ErrInvalid) || got != (routing.LaunchSummary{}) {
			t.Fatal("expired launch packet accepted")
		}
		got, err = r.Approval(t.Context(), digest, signed, 0)
		requireNoGrant(t, got, err, routing.ErrInvalid)
		// Expiration of the launch review does not cancel a committed handover.
		must(t, g.Check(s.Members[3], time.UnixMilli(cut).Add(time.Millisecond)))
	})
}
