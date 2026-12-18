//go:build darwin && arm64 && cgo

package main

import (
	"testing"
)

func TestExistingDeploymentTermsAcrossRestart(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	q := f.request("existing-terms", 901)
	q.MemoryBytes = 513 << 20
	a, _ := f.prepare(t, h, q)
	id, release := [32]byte(a.Id), [32]byte(a.Release)
	check := func(h *agentHost) {
		t.Helper()
		seconds, memory, err := h.ExistingDeploymentTerms(t.Context(), id, release)
		if err != nil || seconds != q.Seconds || memory != q.MemoryBytes {
			t.Fatal("original terms", seconds, memory, err)
		}
		if _, _, err := h.ExistingDeploymentTerms(t.Context(), id, [32]byte{}); err == nil {
			t.Fatal("accepted other release")
		}
		if _, _, err := h.ExistingDeploymentTerms(t.Context(), [32]byte{}, release); err == nil {
			t.Fatal("accepted other agent")
		}
	}
	check(h)
	h.Close()
	h = f.open(t)
	check(h)
	current, err := h.find(id, release)
	if err != nil {
		t.Fatal(err)
	}
	current.record.Payload[0] ^= 1
	if _, _, err := h.ExistingDeploymentTerms(t.Context(), id, release); err == nil {
		t.Fatal("changed stored release")
	}
}
