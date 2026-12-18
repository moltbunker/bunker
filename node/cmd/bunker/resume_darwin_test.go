//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	pb "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

// Use a real authenticated local server with an in-memory owner and host.
// No external signer, vault, compiler or worker runs in this test.
type resumeFixture struct {
	api.AgentHost
	mu      sync.Mutex
	agent   *pb.Agent
	calls   []string
	failure string
}

func (s *resumeFixture) Snapshot() ([]*pb.Agent, uint64, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current := proto.Clone(s.agent).(*pb.Agent)
	// After the owner opens the vault, make readiness visible on the next poll.
	if len(s.calls) != 0 && (current.State == pb.Agent_STATE_STARTING || current.State == pb.Agent_STATE_DEGRADED) {
		s.agent.State = pb.Agent_STATE_READY
		for _, slot := range s.agent.Clones {
			slot.State = pb.Clone_STATE_READY
		}
	}
	return []*pb.Agent{current}, 1, nil
}

func (s *resumeFixture) ExistingDeploymentTerms(_ context.Context, id, release [32]byte) (uint32, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != [32]byte(s.agent.Id) || release != [32]byte(s.agent.Release) {
		return 0, 0, api.ErrAgentState
	}
	return 901, 513 << 20, nil
}

func (s *resumeFixture) Open(_ context.Context, q *pb.OpenOwnerRequest) ([32]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if q.Action != pb.OpenOwnerRequest_ACTION_OPEN {
		return [32]byte{}, api.ErrOwnerRefused
	}
	s.calls = append(s.calls, "open")
	if s.failure == "owner" {
		pub, _, err := ed25519.GenerateKey(nil)
		return [32]byte(pub), err
	}
	return [32]byte(s.agent.Owner), nil
}

func (s *resumeFixture) ApproveRelease(_ context.Context, _ api.AgentHost, q *pb.OwnerAgentRequest) (*pb.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, "release")
	if s.agent.State != pb.Agent_STATE_PREPARED || !bytes.Equal(q.Decision, s.agent.Component) {
		return nil, api.ErrAgentState
	}
	if s.failure == "cancel" {
		return nil, api.ErrOwnerCancelled
	}
	s.agent.State = pb.Agent_STATE_READY
	for _, slot := range s.agent.Clones {
		slot.State = pb.Clone_STATE_READY
	}
	return proto.Clone(s.agent).(*pb.Agent), nil
}

func (s *resumeFixture) Prove(_ context.Context, id, release [32]byte) ([32]byte, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, "proof")
	if s.failure == "stale" || id != [32]byte(s.agent.Id) || release != [32]byte(s.agent.Release) {
		return [32]byte{}, nil, api.ErrAgentState
	}
	return [32]byte{7}, []byte("fresh evidence"), nil
}

func (s *resumeFixture) ApproveActivation(_ context.Context, _ api.AgentHost, q *pb.OwnerAgentRequest) (*pb.Agent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, "activation")
	if s.agent.State != pb.Agent_STATE_READY || [32]byte(q.Decision) != ([32]byte{7}) {
		return nil, api.ErrAgentState
	}
	s.agent.State = pb.Agent_STATE_SERVING
	s.agent.Activation = bytes.Clone(q.Decision)
	for _, slot := range s.agent.Clones {
		slot.State = pb.Clone_STATE_SERVING
	}
	if s.failure == "lost" {
		return nil, errors.New("lost reply")
	}
	return proto.Clone(s.agent).(*pb.Agent), nil
}

func TestResumeDeployment(t *testing.T) {
	for _, tt := range []struct {
		phase   string
		failure string
		want    []string
	}{
		{"prepared", "", []string{"open", "release", "proof", "activation"}},
		{"prepared", "owner", []string{"open"}},
		{"prepared", "cancel", []string{"open", "release"}},
		{"starting", "", []string{"open", "proof", "activation"}},
		{"degraded", "", []string{"open", "proof", "activation"}},
		{"ready", "", []string{"open", "proof", "activation"}},
		{"ready", "stale", []string{"open", "proof"}},
		{"ready", "lost", []string{"open", "proof", "activation"}},
		{"stopped", "stop", nil},
		{"expired", "expired", nil},
	} {
		t.Run(tt.phase+"-"+tt.failure, func(t *testing.T) {
			public, _, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			now := uint64(time.Now().Unix())
			pin := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
			a := &pb.Agent{Id: pin(1), Name: "shift", Owner: public, Release: pin(2), Component: pin(3), Routes: []string{"shift"}, CreatedUnix: now, ExpiresUnix: now + 901, State: pb.Agent_STATE_PREPARED}
			slot := pb.Clone_STATE_STOPPED
			switch tt.phase {
			case "starting":
				a.State, slot = pb.Agent_STATE_STARTING, pb.Clone_STATE_STARTING
			case "degraded":
				a.State, slot = pb.Agent_STATE_DEGRADED, pb.Clone_STATE_CHECKING
			case "ready":
				a.State, slot = pb.Agent_STATE_READY, pb.Clone_STATE_READY
			case "stopped":
				a.State = pb.Agent_STATE_STOPPED
			case "expired":
				a.State, a.CreatedUnix, a.ExpiresUnix = pb.Agent_STATE_EXPIRED, now-901, now
			}
			for i := range 3 {
				a.Clones = append(a.Clones, &pb.Clone{Slot: uint32(i + 1), State: slot, Provider: pin(byte(i + 4)), Spare: pin(byte(10 + i))})
			}
			s := &resumeFixture{agent: a, failure: tt.failure}
			c := deployServices(t, nil, s, s)
			id := hex.EncodeToString(a.Id)
			run := func() (string, error) {
				cmd := resumeCommand(&product{dir: c.dir, json: true})
				var output bytes.Buffer
				cmd.SetOut(&output)
				cmd.SetErr(io.Discard)
				cmd.SilenceUsage = true
				cmd.SetArgs([]string{id, "--vault", "/private/tmp/synthetic/owner.vault"})
				err := cmd.ExecuteContext(t.Context())
				return output.String(), err
			}
			raw, err := run()
			if (err != nil) != (tt.failure != "") || err != nil && raw != "" {
				t.Fatal("unexpected response", err)
			}
			if err == nil || tt.failure == "lost" {
				// Replaying after a successful or lost response only reads state.
				raw, err = run()
				if err != nil || !bytes.Contains([]byte(raw), []byte(id)) {
					t.Fatal("replay", err)
				}
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if !slices.Equal(s.calls, tt.want) {
				t.Fatalf("calls %v, want %v", s.calls, tt.want)
			}
		})
	}
}
