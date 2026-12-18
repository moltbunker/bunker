//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/routing"
)

func collectClaims(t *testing.T, nodes []*transferNode) [3]routing.Claims {
	t.Helper()
	var claims [3]routing.Claims
	ctx := t.Context()
	a := nodes[0]
	for i, n := range nodes {
		n.checkProbe(t, a)
		claims[i].Ready = routing.Observation{Probe: n.probe, Signed: n.readyReply}
		if i == 0 {
			continue
		}
		p, raw, err := a.host.ProbeRetention(ctx, n.host.Contact(), n.slot, n.receipt)
		if err != nil || peer.VerifyRetention(p, raw, time.Now()) != nil || p.Endpoint != n.probe.Endpoint || p.Challenge == n.probe.Challenge {
			t.Fatal("remote storage acknowledgement", i, err)
		}
		if duplicate, err := n.retention.ProbeRetention(ctx, a.id.Public(), p); err == nil || len(duplicate) != 0 {
			t.Fatal("retention replay")
		}
		claims[i].Retained = routing.Observation{Probe: p, Signed: raw}
	}
	return claims
}

func authorizeRoutes(t *testing.T, f fixtureRelease, approve approveSchedule, nodes []*transferNode, services []*Serving, restart func()) (routing.Schedule, [32]byte, []byte, []byte) {
	t.Helper()
	ctx := t.Context()
	v := f.verify(t)
	a := nodes[0]
	claims := collectClaims(t, nodes)
	s := routing.Schedule{Release: f.pin, Plan: v.PlanDigest(), Deployment: a.slot.Deployment, ExpiresMS: a.slot.EndsMS}
	for _, n := range nodes {
		s.Members = append(s.Members, routing.Member{Slot: n.slot, Receipt: n.probe.Receipt, Endpoint: n.probe.Endpoint})
	}
	s.IssuedMS = time.Now().UnixMilli()
	raw, err := routing.Payload(v, s)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	review := func(schedule routing.Schedule, c [3]routing.Claims) routing.LaunchReview {
		t.Helper()
		r, err := a.db.ReviewLaunch(ctx, "author", v, f.envelope, schedule, c)
		if err != nil {
			t.Fatal("launch review", err)
		}
		return r
	}
	for _, change := range []func(*[3]routing.Claims){
		func(c *[3]routing.Claims) { c[1].Ready, c[2].Ready = routing.Observation{}, routing.Observation{} },
		func(c *[3]routing.Claims) { c[2].Retained = routing.Observation{} },
		func(c *[3]routing.Claims) { c[2].Retained = c[1].Retained },
		func(c *[3]routing.Claims) { c[0].Retained = c[0].Ready },
		func(c *[3]routing.Claims) { c[2].Retained = c[2].Ready },
		func(c *[3]routing.Claims) { c[1].Ready.Probe.IssuedMS++ },
		func(c *[3]routing.Claims) { c[1].Retained.Probe.Challenge = c[2].Ready.Probe.Challenge },
	} {
		altered := claims
		change(&altered)
		if out, err := a.db.ReviewLaunch(ctx, "author", v, f.envelope, s, altered); err == nil || len(out.Packet()) != 0 {
			t.Fatal("invalid launch accepted")
		}
	}
	if _, err := a.db.ReviewLaunch(ctx, "other", v, f.envelope, s, claims); err == nil {
		t.Fatal("wrong caller")
	}
	minimum := claims
	minimum[2].Ready = routing.Observation{}
	r := review(s, minimum)
	if r.Digest() != digest || r.Copies()[2].ReadyUntilMS != 0 || r.Copies()[2].RetainedUntilMS != s.ExpiresMS {
		t.Fatal("wrong minimum review")
	}
	// The signer must enforce the same checks even if the requester is dishonest.
	packet, err := a.db.PrepareLaunch(ctx, "author", r, digest)
	if err != nil || !bytes.Equal(packet, r.Packet()) {
		t.Fatal("durable launch proposal", err)
	}
	packet[len(packet)-1] ^= 1
	approve(false, digest, packet)
	approve(false, f.pin.Digest, r.Packet())
	lost := approve(true, digest, r.Packet())
	if _, err := r.Approval(ctx, digest, lost); err != nil {
		t.Fatal(err)
	}
	if got := approve(true, digest, r.Packet()); !bytes.Equal(got, lost) {
		t.Fatal("non-idempotent approval")
	}
	all := review(s, claims)
	if _, err := all.Approval(ctx, digest, lost); err == nil {
		t.Fatal("substituted evidence")
	}
	fork := s
	fork.ExpiresMS--
	other := review(fork, claims)
	if _, err := a.db.PrepareLaunch(ctx, "author", other, other.Digest()); err == nil {
		t.Fatal("proposal fork")
	}
	approve(false, other.Digest(), other.Packet())
	restart()
	s, restoredPin, err := a.db.PreparedLaunch(ctx, "author", a.slot.Deployment, v)
	if err != nil || restoredPin != digest {
		t.Fatal("restore proposal", err)
	}

	// A lost owner reply may outlive every proof. Wait for real expiry, then
	// supply independent fresh probes without changing the schedule.
	select {
	case <-time.After(time.Until(time.UnixMilli(s.IssuedMS + 15001))):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := a.db.CommitLaunch(ctx, "author", r, digest, lost); err == nil {
		t.Fatal("expired launch proof committed")
	}
	approve(false, digest, r.Packet())
	fresh := review(s, collectClaims(t, nodes))
	for i, status := range fresh.Copies() {
		if status.Provider != nodes[i].slot.Provider || status.ReadyUntilMS <= time.Now().UnixMilli() ||
			(status.RetentionProofUntilMS > time.Now().UnixMilli()) != (i != 0) {
			t.Fatal("wrong placement status", i)
		}
	}
	retry, err := a.db.PrepareLaunch(ctx, "author", fresh, restoredPin)
	if err != nil {
		t.Fatal("retry proposal", err)
	}
	signed := approve(true, restoredPin, retry)
	grant, err := fresh.Approval(ctx, digest, signed)
	if err != nil || bytes.Equal(lost, signed) {
		t.Fatal("fresh launch", err)
	}
	if services[0].Enable(ctx, a.ready, a.probe, grant) == nil {
		t.Fatal("activation before durable commit")
	}
	if a.db.CommitLaunch(ctx, "other", fresh, digest, signed) == nil {
		t.Fatal("wrong author")
	}
	if a.db.CommitLaunch(ctx, "author", fresh, other.Digest(), signed) == nil {
		t.Fatal("wrong pin")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := a.db.CommitLaunch(canceled, "author", fresh, digest, signed); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled launch", err)
	}
	if a.db.CheckActivation(ctx, f.pin, digest) == nil {
		t.Fatal("partial launch pin")
	}
	for range 2 {
		if err := a.db.CommitLaunch(ctx, "author", fresh, digest, signed); err != nil {
			t.Fatal("record launch", err)
		}
	}
	if got, err := a.db.RecoverLaunch(ctx, "other", s.Deployment, v, digest); err == nil || len(got) != 0 {
		t.Fatal("cross-author recovery")
	}
	return s, digest, signed, lost
}
