package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

func historyKinds(h *agentHistory) []v1.AgentEvent_Kind {
	var kinds []v1.AgentEvent_Kind
	for _, e := range h.History() {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

func cloneEvent(kind v1.AgentEvent_Kind, slot uint32) *v1.AgentEvent {
	return &v1.AgentEvent{Kind: kind, Agent: bytes.Repeat([]byte{7}, 32), Name: "prover", Slot: slot}
}

const (
	started = v1.AgentEvent_KIND_DAEMON_STARTED
	stopped = v1.AgentEvent_KIND_DAEMON_STOPPED
	lost    = v1.AgentEvent_KIND_DAEMON_LOST
	alive   = v1.AgentEvent_KIND_CLONE_ALIVE
	dark    = v1.AgentEvent_KIND_CLONE_DARK
)

// The record survives a restart. A daemon that said it stopped is believed. One
// that ended without a word ran until its last beat, and no later.
func TestHistoryAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	clock := time.Unix(1_800_000_000, 0)
	now := func() time.Time { return clock }
	h := openHistory(dir, now)
	clock = clock.Add(10 * time.Second)
	h.add(cloneEvent(alive, 2))
	clock = clock.Add(time.Minute)
	h.add(&v1.AgentEvent{Kind: stopped})

	clock = clock.Add(time.Hour)
	h = openHistory(dir, now)
	if got := historyKinds(h); !slices.Equal(got, []v1.AgentEvent_Kind{started, alive, stopped, started}) {
		t.Fatal("after a clean stop:", got)
	}
	h.add(cloneEvent(alive, 1))
	clock = clock.Add(90 * time.Second)
	h.beat()
	beat := clock
	// The daemon is killed here. The Mac stays off for a day.
	clock = clock.Add(24 * time.Hour)
	h = openHistory(dir, now)
	events := h.History()
	if got := historyKinds(h); !slices.Equal(got[len(got)-3:], []v1.AgentEvent_Kind{alive, lost, started}) {
		t.Fatal("after a kill:", got)
	}
	if at := events[len(events)-2].AtUnix; at != uint64(beat.Unix()) {
		t.Fatalf("the daemon was lost at %d, its last beat was %d", at, beat.Unix())
	}
	if events[len(events)-1].AtUnix != uint64(clock.Unix()) {
		t.Fatal("the new start has the wrong time")
	}
	for i, e := range events {
		if rpc.CheckAgentEvent(e) != nil || (i > 0 && e.AtUnix < events[i-1].AtUnix) {
			t.Fatalf("event %d is invalid or out of order: %v", i, e)
		}
	}
}

// A clock that jumps back never puts a later event before an earlier one.
func TestHistoryTimeNeverGoesBack(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	h := openHistory(t.TempDir(), func() time.Time { return clock })
	clock = clock.Add(-time.Hour)
	h.add(cloneEvent(alive, 1))
	if events := h.History(); len(events) != 2 || events[1].AtUnix != events[0].AtUnix {
		t.Fatal("an event went back in time:", events)
	}
}

// Damage costs the damaged lines only. Nothing in the file is trusted: an
// event that the control protocol would refuse is dropped.
func TestHistorySkipsDamage(t *testing.T) {
	dir := t.TempDir()
	clock := time.Unix(1_800_000_000, 0)
	good := string(historyBytes(&v1.AgentEvent{AtUnix: 1_700_000_000, Kind: alive, Agent: bytes.Repeat([]byte{7}, 32), Name: "prover", Slot: 3, Spare: true}))
	later := string(historyBytes(&v1.AgentEvent{AtUnix: 1_700_000_500, Kind: dark, Agent: bytes.Repeat([]byte{7}, 32), Name: "prover", Slot: 3}))
	raw := strings.Join([]string{
		good,
		"not json\n",
		`{"t":1700000100,"k":99,"a":"` + strings.Repeat("07", 32) + `","n":"prover","s":1}` + "\n", // unknown kind
		`{"t":1700000100,"k":1,"a":"zz","n":"prover","s":1}` + "\n",                                // not an agent
		`{"t":1700000100,"k":1,"a":"` + strings.Repeat("07", 32) + `","n":"Bad Name","s":1}` + "\n",
		`{"t":1700000100,"k":1,"a":"` + strings.Repeat("07", 32) + `","n":"prover","s":4}` + "\n", // no such clone
		`{"t":1700000100,"k":8,"a":"` + strings.Repeat("07", 32) + `","n":"prover"}` + "\n",       // the daemon is no agent
		`{"t":1600000000,"k":2,"a":"` + strings.Repeat("07", 32) + `","n":"prover","s":3}` + "\n", // back in time
		`{"t":1700000200,"k":1,"n":"` + strings.Repeat("x", 4096) + `"}` + "\n",                   // far too long
		later,
		`{"t":1700000600,"k":2,"a":"`, // cut short by a crash
	}, "")
	if os.WriteFile(filepath.Join(dir, agentHistoryFile), []byte(raw), 0600) != nil {
		t.Fatal("write history")
	}
	h := openHistory(dir, func() time.Time { return clock })
	if got := historyKinds(h); !slices.Equal(got, []v1.AgentEvent_Kind{alive, dark, lost, started}) {
		t.Fatal("kept:", got)
	}
	if first := h.History()[0]; first.Slot != 3 || !first.Spare || first.Name != "prover" || first.AtUnix != 1_700_000_000 {
		t.Fatal("the good line changed:", first)
	}
}

// A link in place of the record is neither read nor written through.
func TestHistoryRefusesALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	secret := string(historyBytes(cloneEvent(alive, 1)))
	secret = strings.Replace(secret, `"t":0`, `"t":1700000000`, 1)
	if os.WriteFile(target, []byte(secret), 0600) != nil || os.Symlink(target, filepath.Join(dir, agentHistoryFile)) != nil {
		t.Fatal("set up link")
	}
	h := openHistory(dir, time.Now)
	h.add(cloneEvent(alive, 2))
	if got := historyKinds(h); !slices.Equal(got, []v1.AgentEvent_Kind{started, alive}) {
		t.Fatal("read through a link:", got)
	}
	if now, _ := os.ReadFile(target); string(now) != secret {
		t.Fatal("wrote through a link")
	}
}

// The record stays bounded in memory and on disk, and keeps the newest.
func TestHistoryStaysBounded(t *testing.T) {
	dir := t.TempDir()
	clock := time.Unix(1_800_000_000, 0)
	h := openHistory(dir, func() time.Time { return clock })
	for i := range 5 * agentHistoryKeep {
		clock = clock.Add(time.Second)
		h.add(cloneEvent(alive, uint32(i%3)+1))
	}
	last := h.History()
	raw, err := os.ReadFile(filepath.Join(dir, agentHistoryFile))
	if err != nil || len(last) != agentHistoryKeep || bytes.Count(raw, []byte("\n")) > 2*agentHistoryKeep {
		t.Fatalf("kept %d events and %d lines", len(last), bytes.Count(raw, []byte("\n")))
	}
	if last[len(last)-1].AtUnix != uint64(clock.Unix()) {
		t.Fatal("the newest event is missing")
	}
	h.add(&v1.AgentEvent{Kind: stopped})
	again := openHistory(dir, func() time.Time { return clock }).History()
	if len(again) != agentHistoryKeep || again[len(again)-2].Kind != stopped || again[len(again)-3].AtUnix != uint64(clock.Unix()) {
		t.Fatal("a reload lost the newest events")
	}
	if _, err := os.Lstat(filepath.Join(dir, agentHistoryFile+".next")); err == nil {
		t.Fatal("a rewrite left its draft behind")
	}
}
