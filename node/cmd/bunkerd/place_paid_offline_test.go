//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/settlement"
	"bunker.local/node/internal/wasmapp"
)

// As in TestAgentOnNodes, the real four place stores and protocol are used
// with disposable keys and no executable worker. Chain time is synthetic.
func TestPaidPlacementStopsOffline(t *testing.T) {
	f, owner, hosts := placedFixture(t, 4)
	// Only the preparation path needs to know this deployment requires
	// payment. Feed the verified-chain summary directly below.
	owner.net.payments = &settlement.Wallet{}
	q := f.request("paid", 24*3600)
	q.Placement = v1.PrepareAgentRequest_PLACEMENT_NODES
	a, body := f.prepare(t, owner, q)
	agent, release := [32]byte(a.Id), [32]byte(a.Release)
	r, err := records.DecodeUnsigned[wasmapp.Release](body)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := r.Activation(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	approval := f.seal(t, f.key, activation)
	current, err := owner.find(agent, release)
	if err != nil || !current.place.Paid {
		t.Fatal("missing paid placement")
	}
	enroll := enrollMessage{Agent: agent, Release: release, Signed: f.seal(t, f.key, body)}
	if !owner.net.all(t.Context(), current.place.Nodes, placeEnroll, enroll) {
		t.Fatal("provider enrollment failed")
	}
	say := func(m signedMessage) bool {
		t.Helper()
		return owner.net.all(t.Context(), current.place.Nodes, placeActivate, m)
	}
	msg := signedMessage{Agent: agent, Release: release, Signed: approval}
	if say(msg) {
		t.Fatal("paid activation without a term")
	}
	pin := sha256.Sum256(activation)
	now := time.Now().Unix()
	msg.Term = &paidTerm{Started: 10, Observed: 20, Hours: 1, Until: now + 3600, Release: release, Activation: pin}
	bad := msg
	bad.Signed = enroll.Signed
	if say(bad) {
		t.Fatal("the release alone set a deadline")
	}
	if !say(msg) {
		t.Fatal("activation failed")
	}
	check := func(hours uint64, minEnd, maxEnd int64) {
		t.Helper()
		for _, node := range hosts {
			p := node.place(t)
			if p == nil || !p.record.Paid {
				t.Fatal("unknown place")
			}
			got, err := readPaidTerm(p.dir, release, pin, r.Expires)
			if err != nil || got.Hours != hours || got.Until < minEnd || got.Until > maxEnd {
				t.Fatal("incorrect persisted provider term", got.Hours, got.Until, err)
			}
		}
	}
	check(1, now+3590, now+3599)
	msg.Term.Hours = 2
	msg.Term.Until = now + 7200
	raw, err := records.Canonical(msg)
	if err != nil {
		t.Fatal(err)
	}
	stranger, _, _ := ed25519.GenerateKey(nil)
	if status, _, _ := hosts[0].host.Place(t.Context(), stranger, placeActivate, raw); status != placeRefused {
		t.Fatal("a different requester extended the place")
	}
	if err := enrollFleet(t.Context(), current.dir, fleetHex(release), fleetHex(r.Owner), enroll.Signed); err != nil {
		t.Fatal(err)
	}
	spec, err := readFleet(current.dir)
	if err != nil {
		t.Fatal(err)
	}
	var paid settlement.Result
	paid.Summary.Status, paid.Summary.Hours = 2, 1
	paid.Summary.StartedAt, paid.Summary.ObservedAt = 10, 20
	paid.Summary.Release = "0x" + fleetHex(release)
	before := time.Unix(now, 0)
	if owner.recordPaid(t.Context(), current, paid, before, false) != nil || spec.activate(t.Context(), approval) != nil {
		t.Fatal("owner did not persist the verified activation and paid ceiling")
	}
	paid.Summary.Hours = 2
	hosts[0].off = true
	if owner.recordPaid(t.Context(), current, paid, before, true) == nil {
		t.Fatal("extension acknowledged while a provider was absent")
	}
	hosts[0].off = false
	if err := owner.recordPaid(t.Context(), current, paid, before, true); err != nil {
		t.Fatal("authenticated extension retry failed", err)
	}
	check(2, now+7190, now+7199)
	// Simulate chain time having advanced. The owner sends no further
	// messages. All primaries and the spare supervisor must stop locally.
	until := time.Now().Unix() + 2
	msg.Term.Observed += 7100
	msg.Term.Until = until
	if !say(msg) {
		t.Fatal("shortened deadline was not accepted")
	}
	check(2, until, until)
	for _, node := range hosts {
		p := node.place(t)
		node.host.mu.Lock()
		run := p.run
		node.host.mu.Unlock()
		if run != nil {
			select {
			case <-run.done:
			case <-time.After(5 * time.Second):
				t.Fatal("provider still running after local deadline")
			}
		}
	}
	for _, node := range hosts {
		p, err := loadPlace(node.place(t).dir)
		if err != nil || !errors.Is(node.host.start(p), errPaidElapsed) {
			t.Fatal("an offline restart granted a fresh term", err)
		}
	}
	msg.Term.Until = time.Now().Unix() + 80
	if say(msg) {
		t.Fatal("a replay granted a fresh term")
	}
}
