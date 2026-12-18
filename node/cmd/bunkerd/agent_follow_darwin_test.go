//go:build darwin && arm64 && cgo

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/api"
)

func TestAgentFollow(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	ctx := t.Context()
	live := "github.com/moltbunker/prover@" + strings.Repeat("a", 40) + "/agents/one"
	next := "github.com/moltbunker/prover@" + strings.Repeat("b", 40) + "/agents/one"
	req := f.request("follow-1", 600)
	req.Source = live
	a, _ := f.prepare(t, h, req)
	if a.Source != live || a.Follow != "" || a.Update != "" {
		t.Fatalf("a new agent follows %q", a.Follow)
	}
	id, release := [32]byte(a.Id), [32]byte(a.Release)
	note := filepath.Join(h.agents[id].dir, agentFollowFile)

	// A newer version can't be noted while nothing is followed.
	if _, err := h.Follow(ctx, id, release, "main", next, true); !errors.Is(err, api.ErrAgentState) {
		t.Fatalf("a version without following gave %v", err)
	}
	for _, bad := range []string{"feature/x", strings.Repeat("c", 40), "..", "a b"} {
		if _, err := h.Follow(ctx, id, release, bad, "", false); !errors.Is(err, api.ErrAgentInvalid) {
			t.Errorf("following %q gave %v", bad, err)
		}
	}
	if h.following() || exists(t, note) {
		t.Fatal("a refused request turned following on")
	}
	if a, err := h.Follow(ctx, id, release, "main", "", false); err != nil || a.Follow != "main" || a.Update != "" || !h.following() {
		t.Fatalf("following main gave %+v, %v", a, err)
	}
	for name, other := range map[string]string{
		"the running version": live,
		"another repository":  "github.com/moltbunker/other@" + strings.Repeat("b", 40) + "/agents/one",
		"another folder":      "github.com/moltbunker/prover@" + strings.Repeat("b", 40) + "/agents/two",
	} {
		if _, err := h.Follow(ctx, id, release, "main", other, true); !errors.Is(err, api.ErrAgentInvalid) {
			t.Errorf("%s as a new version gave %v", name, err)
		}
	}
	// A look that began under another branch is too late.
	if _, err := h.Follow(ctx, id, release, "release", next, true); !errors.Is(err, api.ErrAgentState) {
		t.Fatalf("a late answer gave %v", err)
	}
	before := h.show(h.agents[id])
	if a, err := h.Follow(ctx, id, release, "main", next, true); err != nil || a.Update != next || !a.UpdateBuilt {
		t.Fatalf("noting a version gave %+v, %v", a, err)
	} else if a.State != before.State || string(a.Release) != string(before.Release) || a.Source != live {
		t.Fatal("noting a version changed the agent itself")
	}
	// Asking to follow the same branch again keeps what was seen.
	if a, err := h.Follow(ctx, id, release, "main", "", false); err != nil || a.Update != next || !a.UpdateBuilt {
		t.Fatalf("following again gave %+v, %v", a, err)
	}

	// The note outlives the daemon. A damaged one only means nothing is followed.
	h.Close()
	h = f.open(t)
	if a := h.show(h.agents[id]); a.Follow != "main" || a.Update != next || !a.UpdateBuilt {
		t.Fatalf("after a restart the agent follows %+v", a)
	}
	if a, err := h.Follow(ctx, id, release, "release", "", false); err != nil || a.Follow != "release" || a.Update != "" || a.UpdateBuilt {
		t.Fatalf("another branch gave %+v, %v", a, err)
	}
	if a, err := h.Follow(ctx, id, release, "release", next, false); err != nil || a.Update != next || a.UpdateBuilt {
		t.Fatalf("a version that can't be built gave %+v, %v", a, err)
	}
	h.Close()
	if os.Remove(note) != nil || os.WriteFile(note, []byte(`{"follow":"../x"}`), 0600) != nil {
		t.Fatal("damage the note")
	}
	h = f.open(t)
	if a := h.show(h.agents[id]); a.Follow != "" || a.Update != "" || h.following() {
		t.Fatalf("a damaged note is followed: %+v", a)
	}
	if a, err := h.Follow(ctx, id, release, "HEAD", "", false); err != nil || a.Follow != "HEAD" {
		t.Fatalf("following the main branch gave %+v, %v", a, err)
	}
	if a, err := h.Follow(ctx, id, release, "", "", false); err != nil || a.Follow != "" || exists(t, note) || h.following() {
		t.Fatalf("turning it off gave %+v, %v", a, err)
	}

	// An agent from a local folder has nothing to follow.
	local := f.request("follow-2", 600)
	local.Name = "local"
	b, _ := f.prepare(t, h, local)
	if _, err := h.Follow(ctx, [32]byte(b.Id), [32]byte(b.Release), "main", "", false); !errors.Is(err, api.ErrAgentInvalid) {
		t.Fatalf("following a local folder gave %v", err)
	}
}

func TestFollowLoop(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	req := f.request("loop-1", 600)
	req.Source = "github.com/moltbunker/prover@" + strings.Repeat("a", 40)
	a, _ := f.prepare(t, h, req)
	looks := make(chan struct{}, 8)
	h.look = func(context.Context) { looks <- struct{}{} }
	h.runs.Go(func() { h.followLoop(20*time.Millisecond, 20*time.Millisecond) })

	// Nothing is followed, so nothing is looked for.
	select {
	case <-looks:
		t.Fatal("looked while nothing was followed")
	case <-time.After(150 * time.Millisecond):
	}
	if _, err := h.Follow(t.Context(), [32]byte(a.Id), [32]byte(a.Release), "main", "", false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case <-looks:
		case <-time.After(5 * time.Second):
			t.Fatal("never looked for a followed agent")
		}
	}
	h.Close()
	for len(looks) > 0 {
		<-looks
	}
	select {
	case <-looks:
		t.Fatal("looked after the daemon stopped")
	case <-time.After(100 * time.Millisecond):
	}
}
