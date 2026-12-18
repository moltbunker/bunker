package policy_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
)

func TestLoadAndCheckCOSE(t *testing.T) {
	f := scenario(t)
	anchor := f.anchor(t)
	head := seal(t, f.owner, f.head)
	e, err := policy.Load(anchor, head, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	req, grants := f.grants(t)
	raw := make([][]byte, len(grants))
	for i, g := range grants {
		raw[i] = g.Signature
	}
	if err := e.CheckRecords(t.Context(), req, raw); err != nil {
		t.Fatal("valid signed chain", err)
	}
	for _, invalid := range [][][]byte{nil, {head}, {raw[1], raw[0]}, {raw[0]}, {raw[0], raw[0]}, {make([]byte, 4097)}, {append(bytes.Clone(raw[0]), 0), raw[1]}} {
		if err := e.CheckRecords(t.Context(), req, invalid); err == nil {
			t.Error("accepted invalid COSE records")
		}
	}
	if _, err := policy.Load(anchor, raw[0], f.clock); err == nil {
		t.Fatal("grant substituted for head")
	}
	f.clock.Advance(-time.Second)
	if err := e.CheckRecords(t.Context(), req, raw); !errors.Is(err, policy.ErrStale) {
		t.Error("accepted clock rewind")
	}
}
