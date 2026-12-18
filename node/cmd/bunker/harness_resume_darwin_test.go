//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"testing"
	"time"

	pb "bunker.local/node/internal/rpc/controlv1"
)

// Exercise response loss without a profile, socket, owner prompt or worker.
func pendingHarnessDecision(phase string) (*harnessJob, *pb.Agent) {
	j := &harnessJob{
		Phase: phase, Agent: harnessHash("agent"), Component: harnessHash("component"),
		Receipt: harnessHash("receipt"), Owner: harnessHash("owner"), Route: "test",
	}
	j.Plan = harnessPlan{Generation: 1, Agent: j.Agent, Component: j.Component, Receipt: j.Receipt,
		Routes: []string{j.Route}, Release: harnessHash("release"), Expires: time.Now().Unix() + 600}
	a := &pb.Agent{Id: mustPinBytes(j.Agent), Release: mustPinBytes(j.Plan.Release), Owner: mustPinBytes(j.Owner),
		Component: mustPinBytes(j.Component), Routes: []string{j.Route}, ExpiresUnix: uint64(j.Plan.Expires)}
	if phase == "activation_approval" || phase == "activate" {
		j.Activation = harnessHash("activation")
	}
	return j, a
}

func TestHarnessResumeApproval(t *testing.T) {
	// Older journals may hold an approval submitted before the response was lost.
	for _, phase := range []string{"release_approval", "enroll", "activation_approval", "activate"} {
		t.Run(phase, func(t *testing.T) {
			j, a := pendingHarnessDecision(phase)
			a.State = pb.Agent_STATE_PREPARED
			if j.Activation != "" {
				a.State = pb.Agent_STATE_READY
			}
			if got, err := j.resumePhase(a); err != nil || got != phase {
				t.Fatalf("uncommitted decision: %q, %v", got, err)
			}
			want := "stage"
			a.State = pb.Agent_STATE_READY
			if j.Activation != "" {
				a.State = pb.Agent_STATE_SERVING
				a.Activation = mustPinBytes(j.Activation)
				want = "verify"
			}
			for _, state := range []pb.Agent_State{a.State, pb.Agent_STATE_STARTING, pb.Agent_STATE_DEGRADED} {
				a.State = state
				if got, err := j.resumePhase(a); err != nil || got != want {
					t.Fatalf("committed %s: %q, %v", state, got, err)
				}
			}
			for _, state := range []pb.Agent_State{pb.Agent_STATE_STOPPED, pb.Agent_STATE_EXPIRED, pb.Agent_STATE_UNSPECIFIED} {
				a.State = state
				if got, err := j.resumePhase(a); err == nil || got != "" {
					t.Fatalf("resumed %s", state)
				}
			}
			if j.Phase != phase {
				t.Fatal("read changed persisted phase")
			}
		})
	}
}

func TestHarnessResumeRefusesMismatchedDecision(t *testing.T) {
	for name, change := range map[string]func(*harnessJob, *pb.Agent){
		"agent":     func(_ *harnessJob, a *pb.Agent) { a.Id[0] ^= 1 },
		"release":   func(_ *harnessJob, a *pb.Agent) { a.Release[0] ^= 1 },
		"owner":     func(_ *harnessJob, a *pb.Agent) { a.Owner[0] ^= 1 },
		"component": func(_ *harnessJob, a *pb.Agent) { a.Component[0] ^= 1 },
		"route":     func(_ *harnessJob, a *pb.Agent) { a.Routes[0] = "other" },
		"expiry":    func(_ *harnessJob, a *pb.Agent) { a.ExpiresUnix++ },
		"expired": func(j *harnessJob, a *pb.Agent) {
			j.Plan.Expires = time.Now().Unix() - 1
			a.ExpiresUnix = uint64(j.Plan.Expires)
		},
		"activation":         func(_ *harnessJob, a *pb.Agent) { a.Activation[0] ^= 1 },
		"missing commitment": func(j *harnessJob, _ *pb.Agent) { j.Activation = "" },
		"plan":               func(j *harnessJob, _ *pb.Agent) { j.Plan.Receipt = harnessHash("other") },
		"generation":         func(j *harnessJob, _ *pb.Agent) { j.Plan.Generation++ },
	} {
		t.Run(name, func(t *testing.T) {
			j, a := pendingHarnessDecision("activation_approval")
			a.State = pb.Agent_STATE_SERVING
			a.Activation = mustPinBytes(j.Activation)
			change(j, a)
			if got, err := j.resumePhase(a); err == nil || got != "" {
				t.Fatal("used a mismatched decision", got)
			}
		})
	}
}
