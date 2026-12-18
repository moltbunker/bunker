//go:build darwin && arm64 && cgo

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

// A clone can write without limit. Only the last bytes are kept, and the
// clone never sees a short write.
func TestCloneErrorTailBounded(t *testing.T) {
	var tl tail
	written := 0
	for _, n := range []int{3000, 3000, 10, 1 << 20} {
		chunk := bytes.Repeat([]byte{byte('a' + n%26)}, n)
		got, err := tl.Write(chunk)
		if err != nil || got != n {
			t.Fatalf("short write %d of %d: %v", got, n, err)
		}
		written += n
	}
	if len(tl.b) != 4096 || cap(tl.b) > 2*4096 {
		t.Fatalf("kept %d bytes (capacity %d) of %d", len(tl.b), cap(tl.b), written)
	}
	if !bytes.Equal(tl.b[:3000], bytes.Repeat([]byte{tl.b[0]}, 3000)) {
		t.Fatal("kept bytes out of order")
	}
}

// Only a plain failure code from the clone's JSON log reaches the owner.
func TestCloneLastWords(t *testing.T) {
	capacity := failureReason(errCheckCapacity)
	if !failureCode.MatchString(capacity) {
		t.Fatal("the capacity reason is not a plain code")
	}
	line := func(msg, reason string) string {
		raw, _ := json.Marshal(map[string]string{"level": "ERROR", "msg": msg, "reason": reason})
		return string(raw) + "\n"
	}
	for out, want := range map[string]string{
		line("failed", capacity): capacity,
		`{"level":"WARN","msg":"slow disk"}` + "\n" + line("failed", "profile_locked"): "profile_locked",
		strings.Repeat("noise\n", 2000) + line("failed", capacity):                     capacity,
		line("failed", strings.Repeat("a", 64)):                                        strings.Repeat("a", 64),
		line("failed", strings.Repeat("a", 65)):                                        "unknown",
		line("failed", "/Users/someone/private/profile"):                               "unknown",
		line("failed", "\x1b[31mprofile_locked"):                                       "unknown",
		line("failed", "profile_locked\nforged"):                                       "unknown",
		line("failed", "Profile_Locked"):                                               "unknown",
		line("failed", "profile locked"):                                               "unknown",
		line("failed", "error_42"):                                                     "unknown",
		line("failed", ""):                                                             "unknown",
		line("ready", capacity):                                                        "unknown",
		"failed provider_capacity_unavailable\n":                                       "unknown",
		"\x1b]0;" + capacity + "\x07\n":                                                "unknown",
		"":                                                                             "unknown",
	} {
		s := &fleetSupervisor{}
		s.errs[1] = tail{}
		_, _ = s.errs[1].Write([]byte(out))
		if got := s.lastWords(1); got != want {
			t.Errorf("%q: got %q, want %q", out, got, want)
		}
		if s.lastWords(0) != "unknown" {
			t.Error("read another clone's output")
		}
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Split(l.b.String(), "\n")
}

// A clone that reports no room is shown as a capacity problem, and one that
// just exits as another problem. The daemon log names the reason. Stopping
// the agent clears both.
func TestCloneProblemFromExit(t *testing.T) {
	f := newAgentFixture(t)
	script := filepath.Join(filepath.Dir(f.profile), "no-room")
	raw, _ := json.Marshal(map[string]string{"level": "ERROR", "msg": "failed", "reason": failureReason(errCheckCapacity)})
	if os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s\\n' '"+string(raw)+"' >&2\nexit 1\n"), 0700) != nil {
		t.Fatal("write fake clone")
	}
	for exe, want := range map[string]struct {
		problem v1.Clone_Problem
		reason  string
	}{
		script:           {v1.Clone_PROBLEM_CAPACITY, failureReason(errCheckCapacity)},
		"/usr/bin/false": {v1.Clone_PROBLEM_OTHER, "unknown"},
	} {
		logs := &lockedBuffer{}
		s, err := newAgentHost(t.Context(), f.profile, agentNet{}, slog.New(slog.NewJSONHandler(logs, nil)))
		if err != nil {
			t.Fatal("open agents", err)
		}
		h := s.(*agentHost)
		h.exe = exe
		a, payload := f.prepare(t, h, f.request("request-"+filepath.Base(exe), 600))
		id, release := [32]byte(a.Id), [32]byte(a.Release)
		if _, err := h.Enroll(t.Context(), id, release, f.seal(t, f.key, payload)); err != nil {
			h.Close()
			t.Fatal("enroll", err)
		}
		var clone *v1.Clone
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			agents, _, _ := h.Snapshot()
			for _, got := range agents {
				if err := rpc.CheckAgent(got); err != nil {
					h.Close()
					t.Fatal("invalid snapshot", err)
				}
				if bytes.Equal(got.Id, a.Id) && got.Clones[0].Problem != 0 {
					clone = got.Clones[0]
				}
			}
			if clone != nil {
				break
			}
		}
		if clone == nil || clone.Problem != want.problem ||
			clone.State != v1.Clone_STATE_REPLACING && clone.State != v1.Clone_STATE_STARTING && clone.State != v1.Clone_STATE_FAILED {
			h.Close()
			t.Fatalf("%s: clone 1 = %v", exe, clone)
		}
		logged := false
		for _, l := range logs.lines() {
			var entry struct {
				Msg, Reason string
				Clone       int
			}
			if json.Unmarshal([]byte(l), &entry) == nil && entry.Msg == "clone stopped" && entry.Clone == 1 {
				logged = logged || entry.Reason == want.reason
			}
			if strings.Contains(l, f.profile) || strings.Contains(l, "\x1b") {
				t.Errorf("log leaks a path or escape: %q", l)
			}
		}
		if !logged {
			t.Errorf("%s: no log line with reason %q", exe, want.reason)
		}
		got, err := h.Change(t.Context(), id, release, v1.ChangeAgentRequest_CHANGE_STOP, 0)
		if err != nil || rpc.CheckAgent(got) != nil {
			h.Close()
			t.Fatal("stop", err)
		}
		for _, c := range got.Clones {
			if c.Problem != 0 {
				t.Errorf("stopped clone %d keeps %s", c.Slot, c.Problem)
			}
		}
		if _, err := h.Change(t.Context(), id, release, v1.ChangeAgentRequest_CHANGE_REMOVE, 0); err != nil {
			t.Error("remove", err)
		}
		h.Close()
	}
}

// A clone is alive from its first checked answer until it leaves service. A
// single missed check, or a start that never answered, says nothing.
func TestCloneAliveAndDark(t *testing.T) {
	var seen []string
	s := &fleetSupervisor{notify: func() {}, saw: func(slot int, alive, spare bool) {
		seen = append(seen, fmt.Sprint(slot, alive, spare))
	}}
	for _, step := range []fleetSlot{
		{State: "starting"}, {State: "ready"}, {State: "serving"}, {State: "serving"}, {State: "checking"}, {State: "serving"},
		{State: "checking"}, {State: "replacing", Replacement: true}, {State: "starting", Replacement: true},
		{State: "serving", Replacement: true}, {State: "failed", Replacement: true}, {State: "failed", Replacement: true},
	} {
		s.update(1, step)
	}
	s.update(0, fleetSlot{State: "replacing"})
	if want := []string{"2 true false", "2 false true", "2 true true", "2 false true"}; !slices.Equal(seen, want) {
		t.Fatalf("saw %q, want %q", seen, want)
	}
}

// What the owner does to an agent is recorded once, in order, and a clone
// that ends because its agent was stopped is not reported as gone dark.
func TestAgentHistoryOfOwnerChanges(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	a, payload := f.prepare(t, h, f.request("request-history", 600))
	id, release := [32]byte(a.Id), [32]byte(a.Release)
	if _, err := h.Enroll(t.Context(), id, release, f.seal(t, f.key, payload)); err != nil {
		t.Fatal("enroll", err)
	}
	for _, change := range []v1.ChangeAgentRequest_Change{v1.ChangeAgentRequest_CHANGE_STOP, v1.ChangeAgentRequest_CHANGE_STOP,
		v1.ChangeAgentRequest_CHANGE_START, v1.ChangeAgentRequest_CHANGE_START, v1.ChangeAgentRequest_CHANGE_STOP, v1.ChangeAgentRequest_CHANGE_REMOVE} {
		if _, err := h.Change(t.Context(), id, release, change, 0); err != nil {
			t.Fatal(change, err)
		}
	}
	h.Close()
	h.Close() // the daemon closes its host on two paths, and one stop is one event
	want := []v1.AgentEvent_Kind{v1.AgentEvent_KIND_DAEMON_STARTED, v1.AgentEvent_KIND_STOPPED, v1.AgentEvent_KIND_STARTED,
		v1.AgentEvent_KIND_STOPPED, v1.AgentEvent_KIND_RETIRED, v1.AgentEvent_KIND_DAEMON_STOPPED}
	events := h.History()
	if got := historyKinds(h.history); !slices.Equal(got, want) {
		t.Fatalf("recorded %v, want %v", got, want)
	}
	for _, e := range events[1:5] {
		if !bytes.Equal(e.Agent, a.Id) || e.Name != a.Name || e.Slot != 0 {
			t.Fatalf("event names another agent: %v", e)
		}
	}
	if rpc.CheckAgentReply(&v1.AgentList{Profile: "p", Generation: 1, Cursor: 1, Events: events}) != nil {
		t.Fatal("the history does not pass the reply check")
	}
	// The agent is gone. Its history is still there after a restart.
	again := f.open(t)
	if got := historyKinds(again.history); !slices.Equal(got, append(want, v1.AgentEvent_KIND_DAEMON_STARTED)) {
		t.Fatalf("after a restart: %v", got)
	}
	if agents, _, _ := again.Snapshot(); len(agents) != 0 {
		t.Fatal("the history file was read as an agent")
	}
}
