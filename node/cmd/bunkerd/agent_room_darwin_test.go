//go:build darwin && arm64 && cgo

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/scheduler"
)

// measured replaces the host memory reading.
func measured(h *agentHost, free uint64, ok bool) {
	h.free = func(context.Context) (uint64, bool) { return free, ok }
}

// need is the free memory a new agent of this request asks for when it is
// the hungriest one on the computer.
func (f agentFixture) need(t *testing.T, h *agentHost, req *v1.PrepareAgentRequest) uint64 {
	t.Helper()
	r, _, err := agentRelease(t.Context(), req, agentID(h.root, req.Owner, req.Header.RequestId))
	if err != nil {
		t.Fatal(err)
	}
	return scheduler.ControlMemoryBytes + 3*cloneRest + cloneWorst(r)
}

// refused checks that a refusal left no folder and no entry behind.
func refused(t *testing.T, h *agentHost, req *v1.PrepareAgentRequest, want error) {
	t.Helper()
	before, err := os.ReadDir(h.root)
	if err != nil {
		t.Fatal(err)
	}
	listed, _, _ := h.Snapshot()
	if a, payload, err := h.Prepare(t.Context(), req); !errors.Is(err, want) || a != nil || payload != nil {
		t.Fatalf("%s: got %v, want %v", req.Header.RequestId, err, want)
	}
	after, err := os.ReadDir(h.root)
	if err != nil {
		t.Fatal(err)
	}
	if now, _, _ := h.Snapshot(); len(after) != len(before) || len(now) != len(listed) {
		t.Fatal("a refused agent left a folder or an entry")
	}
}

// A new agent needs measured memory for the control reserve, three resting
// clones and one clone at its limit. Short by one byte it is refused as
// full. An unreadable reading is busy, which waiting may fix.
func TestAgentRoomFollowsMeasuredMemory(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	req := f.request("small", 600)
	need := f.need(t, h, req)
	t.Logf("a new 512 MiB agent needs %d MiB free", need>>20)
	measured(h, need-1, true)
	refused(t, h, req, api.ErrAgentFull)
	measured(h, 3*cloneRest, true)
	refused(t, h, req, api.ErrAgentFull)
	measured(h, 0, true)
	refused(t, h, req, api.ErrAgentFull)
	measured(h, 1<<40, false)
	refused(t, h, req, api.ErrAgentBusy)
	measured(h, need, true)
	f.prepare(t, h, req)
}

// The spare is for the hungriest clone on the computer. A hosted agent with
// a large limit keeps out a small agent that would fit alone, also after a
// restart, and removing it lets the small one in.
func TestAgentRoomCountsTheHungriestAgent(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	big := f.request("big", 600)
	big.MemoryBytes = 1 << 30
	bigNeed := f.need(t, h, big)
	small := f.request("small", 600)
	smallNeed := f.need(t, h, small)
	if smallNeed >= bigNeed {
		t.Fatal("fixture: the big agent is not hungrier", smallNeed, bigNeed)
	}
	measured(h, bigNeed, true)
	a, _ := f.prepare(t, h, big)
	measured(h, smallNeed, true)
	refused(t, h, small, api.ErrAgentFull)
	h.Close()

	// The limit of a hosted agent comes back from its stored release.
	h = f.open(t)
	measured(h, bigNeed-1, true)
	refused(t, h, small, api.ErrAgentFull)
	measured(h, bigNeed, true)
	f.prepare(t, h, small)

	if _, err := h.Change(t.Context(), [32]byte(a.Id), [32]byte(a.Release), v1.ChangeAgentRequest_CHANGE_REMOVE, 0); err != nil {
		t.Fatal("remove the big agent", err)
	}
	measured(h, smallNeed, true)
	f.prepare(t, h, f.request("another", 600))
}

// The 65th agent is refused as full, whatever memory is free. Asking for a
// draft that exists still returns it.
func TestAgentCountLimitIsFull(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	measured(h, 1<<40, true)
	for i := range rpc.MaxAgents {
		f.prepare(t, h, f.request(fmt.Sprintf("agent-%02d", i), 600))
	}
	refused(t, h, f.request("one-more", 600), api.ErrAgentFull)
	f.prepare(t, h, f.request("agent-07", 600))
	measured(h, 0, false)
	refused(t, h, f.request("one-more", 600), api.ErrAgentFull)
}

// An agent that no clone budget holds is too large, also when memory is
// short: waiting or freeing memory would never let it in.
func TestAgentTooLargeEvenWhenFull(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	req := f.request("performance", 600)
	req.MemoryBytes = 4 << 30
	for _, free := range []uint64{0, 2 << 30, 1 << 40} {
		measured(h, free, true)
		refused(t, h, req, api.ErrAgentTooLarge)
	}
	measured(h, 0, false)
	refused(t, h, req, api.ErrAgentTooLarge)
}
