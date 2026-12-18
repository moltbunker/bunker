package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"testing"

	"bunker.local/node/internal/p2p/loopback"
)

func TestReachFlag(t *testing.T) {
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	options := peerOptions{network: "research", listen: []string{"/ip4/192.168.2.10/udp/4001/quic-v1"},
		invites: []string{hex.EncodeToString(public)}}
	for reach, want := range map[string]loopback.Reach{"": loopback.Local, "local": loopback.Local, "network": loopback.Network} {
		options.reach = reach
		cfg, err := options.config()
		if err != nil || cfg.Reach != want || !cfg.Enabled {
			t.Fatal(reach, cfg.Reach, err)
		}
	}
	for _, reach := range []string{"Network", "lan", "public", "0.0.0.0", " network"} {
		options.reach = reach
		if cfg, err := options.config(); !errors.Is(err, errTransport) || cfg.Enabled || cfg.Reach != loopback.Local {
			t.Fatal("accepted reach", reach, err)
		}
	}
	// A reach without a network asks for a transport that was not described.
	if cfg, err := (peerOptions{reach: "network"}).config(); !errors.Is(err, errTransport) || cfg.Enabled {
		t.Fatal("reach alone enabled a transport", err)
	}
}

func TestMeetingFlags(t *testing.T) {
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pin := hex.EncodeToString(public)
	base := peerOptions{network: "research", reach: "network", listen: []string{"/ip4/192.168.2.10/udp/4001/quic-v1"}}
	point := base
	point.meet = true
	if cfg, err := point.config(); err != nil || !cfg.Meet || len(cfg.Invited) != 0 || !cfg.Enabled {
		t.Fatal("a meeting point that invites nobody", err)
	}
	caller := base
	caller.invites, caller.meetingIssuer, caller.probeThrough = []string{pin}, pin, true
	if cfg, err := caller.config(); err != nil || cfg.Meet || len(cfg.Invited) != 1 {
		t.Fatal("a call through the meeting points", err)
	}
	for name, change := range map[string]func(*peerOptions){
		"nobody invited and not a meeting point": func(o *peerOptions) { *o = base },
		"meeting point with a list":              func(o *peerOptions) { *o = point; o.meetingIssuer = pin },
		"meeting point that calls":               func(o *peerOptions) { *o = point; o.invites, o.probeThrough = []string{pin}, true },
		"call without a pinned list":             func(o *peerOptions) { o.meetingIssuer = "" },
		"call with two peers invited":            func(o *peerOptions) { o.invites = append(o.invites, hex.EncodeToString(make([]byte, 32))) },
		"meeting point alone":                    func(o *peerOptions) { *o = peerOptions{meet: true} },
	} {
		o := caller
		o.invites = append([]string(nil), caller.invites...)
		change(&o)
		if cfg, err := o.config(); !errors.Is(err, errTransport) || cfg.Enabled {
			t.Fatal(name, err)
		}
	}
}
