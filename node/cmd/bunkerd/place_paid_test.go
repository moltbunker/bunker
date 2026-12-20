//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"testing"

	"bunker.local/node/internal/records"
)

func TestPaidDeadlineClamps(t *testing.T) {
	fresh := paidTerm{Started: 100, Observed: 130, Hours: 1, Until: 9000}
	old, err := fresh.limit(paidTerm{}, 1000)
	if err != nil || old.Until != 4570 {
		t.Fatal("ignored chain elapsed time", old.Until, err)
	}
	if next, err := fresh.limit(old, 2000); err != nil || next != old {
		t.Fatal("replay stretched the original deadline")
	}
	if _, err := fresh.limit(old, old.Until); err == nil {
		t.Fatal("restarted an expired term")
	}
	extension := fresh
	extension.Hours = 2
	if next, err := extension.limit(old, 5000); err != nil || next.Until != 8170 {
		t.Fatal("a delayed extension must add only the purchased hour")
	}
	shorter := fresh
	shorter.Observed += 2500
	if next, err := shorter.limit(old, 2000); err != nil || next.Until != 3070 {
		t.Fatal("a verified chain advance must shorten the ceiling")
	}
	for _, bad := range []paidTerm{
		{Started: 101, Observed: 130, Hours: 1, Until: 9000},
		{Started: 100, Observed: 129, Hours: 1, Until: 9000},
		{Started: 100, Observed: 3700, Hours: 1, Until: 9000},
		{Started: 100, Observed: 130, Hours: 0, Until: 9000},
	} {
		if _, err := bad.limit(old, 2000); err == nil {
			t.Fatal("accepted inconsistent chain observation")
		}
	}
}

// The optional paid field must not change the bytes consumed by existing
// nodes for a free release.
func TestPaidPlacementEncoding(t *testing.T) {
	msg := signedMessage{Agent: [32]byte{1}, Release: [32]byte{2}, Signed: []byte{3}}
	want, err := records.Canonical(map[uint64]any{1: msg.Agent, 2: msg.Release, 3: msg.Signed})
	raw, encodeErr := records.Canonical(msg)
	if err != nil || encodeErr != nil || !bytes.Equal(raw, want) {
		t.Fatal("free activation changed")
	}
	msg.Term = &paidTerm{Release: msg.Release, Activation: [32]byte{4}, Started: 5, Observed: 6, Hours: 1, Until: 100}
	raw, err = records.Canonical(msg)
	got, decodeErr := records.DecodeUnsigned[signedMessage](raw)
	if err != nil || decodeErr != nil || got.Term == nil || *got.Term != *msg.Term {
		t.Fatal("lost the prepaid deadline")
	}
}
