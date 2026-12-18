//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

// The daemon looks soon after it starts, then twice an hour. One look is one
// small request to GitHub for each agent that follows its repository.
const (
	followFirst = time.Minute
	followEvery = 30 * time.Minute
)

// Follow sets what an agent follows, or records a newer version that was
// looked at. The running clones, the signed release and its activation stay
// as they are: a newer version goes live only as a new deployment that the
// owner signs.
func (h *agentHost) Follow(ctx context.Context, agent, release [32]byte, follow, update string, built bool) (*v1.Agent, error) {
	a, err := h.find(agent, release)
	if err != nil {
		return nil, err
	}
	if err := h.claim(ctx, a); err != nil {
		return nil, err
	}
	defer func() { <-a.change }()
	h.mu.Lock()
	now := a.follow
	h.mu.Unlock()
	next := agentFollow{Follow: follow, Update: update, Built: built}
	if update == "" && follow == now.Follow {
		next = now // asked for again: what was seen stays
	}
	if update != "" && follow != now.Follow {
		// A look that started before the owner changed their mind.
		return nil, api.ErrAgentState
	}
	if !rpc.ValidAgentFollow(a.record.Source, next.Follow, next.Update, next.Built) {
		return nil, api.ErrAgentInvalid
	}
	if next == now {
		return h.show(a), nil
	}
	// Without the file nothing is followed, so a stop between the two steps
	// only turns following off.
	if err := os.Remove(filepath.Join(a.dir, agentFollowFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, errWasmProfile
	}
	if next.Follow != "" {
		raw, err := json.Marshal(next)
		if err != nil || saveFleetFile(ctx, a.dir, agentFollowFile, raw) != nil {
			return nil, errWasmProfile
		}
	} else if syncFolder(a.dir) != nil {
		return nil, errWasmProfile
	}
	h.mu.Lock()
	a.follow = next
	h.notifyLocked()
	h.mu.Unlock()
	return h.show(a), nil
}

// following reports whether any agent that can still run follows its source.
func (h *agentHost) following() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().Unix()
	for _, a := range h.agents {
		if a.follow.Follow != "" && now < a.record.Expires {
			return true
		}
	}
	return false
}

// followLoop looks one at a time, and not at all while nothing is followed.
func (h *agentHost) followLoop(first, every time.Duration) {
	wait := time.NewTimer(first)
	defer wait.Stop()
	for {
		select {
		case <-h.life.Done():
			return
		case <-wait.C:
		}
		if h.following() {
			h.look(h.life)
		}
		wait.Reset(every)
	}
}
