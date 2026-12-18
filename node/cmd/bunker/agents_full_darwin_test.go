//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
)

// refusingAgents refuses every new agent with err.
type refusingAgents struct {
	api.AgentHost
	err error
}

func (refusingAgents) Snapshot() ([]*pb.Agent, uint64, <-chan struct{}) { return nil, 1, nil }
func (r refusingAgents) Prepare(context.Context, *pb.PrepareAgentRequest) (*pb.Agent, []byte, error) {
	return nil, nil, r.err
}

// A computer without room for another agent tells the owner what to do and
// that the running agents are safe. A busy node still says to try again.
func TestAgentFullMessage(t *testing.T) {
	for _, c := range []struct {
		host error
		want error
		text string
	}{
		{api.ErrAgentFull, errAgentFull, "this computer has no room for another agent right now. Stop or remove an agent, or free some memory, then try again. The agents it runs are not affected"},
		{api.ErrAgentBusy, errAgentBusy, "no clone could take this right now. Try again in a moment"},
	} {
		dir, err := os.MkdirTemp("/private/tmp", "bk-full-")
		if err != nil || os.Chmod(dir, 0700) != nil {
			t.Fatal("create disposable profile")
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		p, err := profile.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		db, err := storage.Open(t.Context(), p.Dir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		server, err := api.Start(api.Config{Dir: p.Dir(), State: db, Agents: refusingAgents{err: c.host}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
			defer cancel()
			_ = server.Shutdown(ctx)
		})
		d := agentDeployment{name: "shift", build: "/private/tmp/build", request: "request-one", seconds: 60, memory: 512 << 20}
		d.component[0], d.receipt[0], d.owner[0] = 1, 2, 3
		_, err = (agentControl{p.Dir()}).prepare(t.Context(), d)
		if !errors.Is(err, c.want) || err.Error() != c.text {
			t.Fatalf("host %v reached the owner as %v", c.host, err)
		}
	}
}
