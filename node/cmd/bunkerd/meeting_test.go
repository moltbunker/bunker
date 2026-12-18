package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"bunker.local/node/internal/discovery"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

func signedList(t *testing.T, key ed25519.PrivateKey, generation uint64) []byte {
	t.Helper()
	m := discovery.Meeting{Network: "research", Issuer: [32]byte(key.Public().(ed25519.PublicKey)), Generation: generation}
	for i := range 3 {
		public, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		m.Points = append(m.Points, discovery.Point{Public: [32]byte(public),
			Addrs: []string{fmt.Sprintf("/ip4/203.0.113.%d/udp/4001/quic-v1", 10+i)}})
	}
	body, err := m.Payload()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := records.Seal(key, body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Each call stands for one start of the daemon on the same profile.
func TestMeetingListAcrossStarts(t *testing.T) {
	profile, shipped := t.TempDir(), t.TempDir()
	if err := os.Chmod(profile, 0700); err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	file := func(name string, raw []byte) string {
		path := filepath.Join(shipped, name)
		if err := os.WriteFile(path, raw, 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	one, two := signedList(t, key, 1), signedList(t, key, 2)
	options := peerOptions{network: "research", reach: "network", meetingIssuer: hex.EncodeToString(public)}
	start := func(list string) (*discovery.Meeting, error) {
		o := options
		o.meetingList = list
		return o.meeting(profile)
	}
	kept := func() []byte {
		raw, err := storage.KeptMeeting(profile)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	if m, err := (peerOptions{network: "research", reach: "network"}).meeting(profile); m != nil || err != nil {
		t.Fatal("a node that asked for no list", m, err)
	}
	if _, err := start(""); !errors.Is(err, errTransport) {
		t.Fatal("started on a list the profile does not have", err)
	}
	if m, err := start(file("one", one)); err != nil || m.Generation != 1 || !bytes.Equal(kept(), one) {
		t.Fatal("first list", err)
	}
	if m, err := start(""); err != nil || m.Generation != 1 || len(m.Points) != 3 {
		t.Fatal("the kept list alone", err)
	}
	if m, err := start(file("two", two)); err != nil || m.Generation != 2 || !bytes.Equal(kept(), two) {
		t.Fatal("newer list", err)
	}
	// An older program still ships the first list. The node keeps the newer.
	if m, err := start(filepath.Join(shipped, "one")); err != nil || m.Generation != 2 || !bytes.Equal(kept(), two) {
		t.Fatal("went back to the shipped list", err)
	}

	// Nothing below may start the node or change what the profile keeps.
	changed := bytes.Clone(signedList(t, key, 3))
	changed[len(changed)/2] ^= 1
	_, stranger, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, list := range map[string]string{
		"changed list":     file("changed", changed),
		"another issuer":   file("stranger", signedList(t, stranger, 9)),
		"oversized":        file("big", make([]byte, 5000)),
		"missing file":     filepath.Join(shipped, "absent"),
		"relative path":    "one",
		"path with a turn": shipped + "/../" + filepath.Base(shipped) + "/one",
	} {
		if m, err := start(list); !errors.Is(err, errTransport) || m != nil || !bytes.Equal(kept(), two) {
			t.Fatal(name, err)
		}
	}
	for name, change := range map[string]func(*peerOptions){
		"default reach":   func(o *peerOptions) { o.reach = "" },
		"another network": func(o *peerOptions) { o.network = "wasm" },
		"short issuer":    func(o *peerOptions) { o.meetingIssuer = o.meetingIssuer[:62] },
		"upper case":      func(o *peerOptions) { o.meetingIssuer = "AB" + o.meetingIssuer[2:] },
		"list alone":      func(o *peerOptions) { o.meetingIssuer, o.meetingList = "", filepath.Join(shipped, "two") },
	} {
		o := options
		change(&o)
		if m, err := o.meeting(profile); !errors.Is(err, errTransport) || m != nil || !bytes.Equal(kept(), two) {
			t.Fatal(name, err)
		}
	}
	// A kept list that was changed on disk is not trusted, and is not
	// quietly replaced by whatever is offered.
	if err := storage.KeepMeeting(profile, changed); err != nil {
		t.Fatal(err)
	}
	if m, err := start(filepath.Join(shipped, "two")); !errors.Is(err, errTransport) || m != nil {
		t.Fatal("trusted or replaced a changed kept list", err)
	}
}
