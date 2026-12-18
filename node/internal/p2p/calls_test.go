//go:build darwin || linux

package p2p

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

func TestCallsOneAddressMayAskFor(t *testing.T) {
	var l callLimit
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	const stranger, other = "203.0.113.9", "198.51.100.7"
	for i := range callsToPeer {
		if !l.allow(stranger, "target", now.Add(time.Duration(i)*time.Second)) {
			t.Fatal("refused call", i+1)
		}
	}
	if l.allow(stranger, "target", now.Add(59*time.Second)) {
		t.Fatal("one address kept asking for one peer")
	}
	// Someone else still reaches that peer, and the stranger other peers.
	if !l.allow(other, "target", now) || !l.allow(stranger, "another", now) {
		t.Fatal("one address's calls counted against another, or one peer's against another")
	}
	// A minute after each call, one more is let through. Not six at once
	// when a minute turns.
	if !l.allow(stranger, "target", now.Add(60*time.Second)) || l.allow(stranger, "target", now.Add(60*time.Second)) ||
		!l.allow(stranger, "target", now.Add(61*time.Second)) {
		t.Fatal("the minute does not slide")
	}

	// The table is bounded. A pair that is in it keeps its count, and
	// quiet pairs make room.
	l = callLimit{}
	for i := range callPairs {
		if !l.allow(fmt.Sprint("a", i), "target", now) {
			t.Fatal("refused pair", i)
		}
	}
	if l.allow("one more", "target", now.Add(time.Second)) || !l.allow("a0", "target", now.Add(time.Second)) {
		t.Fatal("the table grew past its bound, or a counted pair lost its turn")
	}
	if !l.allow("one more", "target", now.Add(time.Minute)) || len(l.calls) != 2 {
		t.Fatal("quiet pairs were not forgotten", len(l.calls))
	}

	from, _ := ma.NewMultiaddr("/ip4/203.0.113.9/udp/4001/quic-v1")
	odd, _ := ma.NewMultiaddr("/dns4/example.com/tcp/1")
	l = callLimit{}
	if !l.AllowConnect("caller", from, "target") || l.AllowConnect("caller", odd, "target") || !l.AllowReserve("caller", odd) {
		t.Fatal("address handling")
	}
}

// One address cannot keep asking a meeting point for the same peer.
func TestMeetingPointRefusesEndlessCalls(t *testing.T) {
	quickly(t)
	p, a, b, c := identity(t), identity(t), identity(t), identity(t)
	point := meeting(t, p, Config{Meet: true, Listen: []string{quicAddr}})
	points := []Contact{point.Contact()}
	first := meeting(t, a, Config{Listen: []string{quicAddr}, Invited: invited(c), Points: points})
	second := meeting(t, b, Config{Listen: []string{quicAddr}, Invited: invited(c), Points: points})
	caller := meeting(t, c, Config{OutboundOnly: true, Invited: invited(a, b), Points: points})
	seated(t, first, 1)
	seated(t, second, 1)
	call := func(to *Host, key peer.ID) error {
		_, err := caller.ProbeThrough(t.Context(), to.Contact().PublicKey)
		for _, conn := range caller.transport.Network().ConnsToPeer(key) {
			_ = conn.Close()
		}
		return err
	}
	for i := range callsToPeer {
		if err := call(first, first.transport.ID()); err != nil {
			t.Fatal("call", i+1, err)
		}
	}
	if err := call(first, first.transport.ID()); !errors.Is(err, ErrProbe) {
		t.Fatal("the point carried one call too many", err)
	}
	// The other peer is still reached, and the first still holds its place.
	if err := call(second, second.transport.ID()); err != nil {
		t.Fatal("call to another peer", err)
	}
	if first.Places() != 1 {
		t.Fatal("the called peer lost its place")
	}
}
