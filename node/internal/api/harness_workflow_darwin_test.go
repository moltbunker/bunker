//go:build darwin && arm64 && cgo && builder_vm

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/testkit"
	"bunker.local/node/internal/wasmapp"
)

// Neither the builder nor the owner mock launches another process. Commit
// both decisions while losing their replies at the journal boundary.
type harnessSteps struct {
	Builder
	*fakeAgents
	t                                              *testing.T
	root                                           string
	agent                                          *pb.Agent
	receipt                                        []byte
	consents, builds, tests, releases, activations int
}

func (s *harnessSteps) Build(_ context.Context, q *pb.BuildAgentRequest) (*pb.BuildAgentReply, error) {
	s.builds++
	if !q.SaveSource || q.Directory != filepath.Join(s.root, "codex", "abcdef0123456789", "build") {
		s.t.Fatal("wrong build target")
	}
	s.receipt, _ = json.Marshal(wasmapp.Receipt{
		Profile: "local-c-v1", Source: hex.EncodeToString(q.SourceSha256), Image: harnessHash("image"), Kit: harnessHash("kit"), Core: harnessHash("core"),
		Component: hex.EncodeToString(s.agent.Component), Route: q.Route, Input: harnessHash(string(q.Input)), Expected: hex.EncodeToString(q.ExpectedSha256), Builds: 2,
	})
	return &pb.BuildAgentReply{RequestId: q.Header.RequestId, Receipt: s.receipt, Reply: []byte("abc")}, nil
}

func (s *harnessSteps) Inspect(_ context.Context, q *pb.InspectBuildRequest) (*pb.BuildReview, error) {
	return &pb.BuildReview{RequestId: q.Header.RequestId, Receipt: s.receipt, ComponentBytes: 96}, nil
}

func (s *harnessSteps) Test(_ context.Context, q *pb.TestBuildRequest) (*pb.TestBuildReply, error) {
	s.tests++
	return &pb.TestBuildReply{RequestId: q.Header.RequestId, ComponentSha256: s.agent.Component, Reply: []byte("abc")}, nil
}

func (s *harnessSteps) Open(_ context.Context, q *pb.OpenOwnerRequest) ([32]byte, error) {
	if q.Selection != filepath.Join(s.root, "codex", "owner", "owner.vault") {
		s.t.Fatal("wrong vault")
	}
	return [32]byte(s.agent.Owner), nil
}

func (s *harnessSteps) state(state pb.Agent_State, clones pb.Clone_State) {
	s.agent.State = state
	for _, clone := range s.agent.Clones {
		clone.State = clones
	}
}

func (s *harnessSteps) Prepare(_ context.Context, q *pb.PrepareAgentRequest) (*pb.Agent, []byte, error) {
	if q.Header.RequestId != "harness-codex-abcdef0123456789" || q.Seconds != 900 || q.MemoryBytes != 512<<20 || q.Placement != pb.PrepareAgentRequest_PLACEMENT_HERE {
		s.t.Fatal("wrong deployment identity or trial")
	}
	payload := []byte("prepared record")
	h := sha256.Sum256(payload)
	s.agent.Release, s.agent.Activation = h[:], nil
	s.agent.CreatedUnix = uint64(time.Now().Unix())
	s.agent.ExpiresUnix = s.agent.CreatedUnix + 900
	s.state(pb.Agent_STATE_PREPARED, pb.Clone_STATE_STOPPED)
	return s.agent, payload, nil
}

func (s *harnessSteps) ApproveRelease(_ context.Context, _ AgentHost, q *pb.OwnerAgentRequest) (*pb.Agent, error) {
	if !bytes.Equal(q.Decision, s.agent.Component) {
		s.t.Fatal("wrong component")
	}
	s.releases++
	s.state(pb.Agent_STATE_READY, pb.Clone_STATE_READY)
	return nil, ErrOwnerCancelled
}

func (s *harnessSteps) ApproveActivation(_ context.Context, _ AgentHost, q *pb.OwnerAgentRequest) (*pb.Agent, error) {
	if !bytes.Equal(q.Decision, agentPin(5)) {
		s.t.Fatal("wrong activation")
	}
	s.activations++
	s.agent.Activation = q.Decision
	s.state(pb.Agent_STATE_SERVING, pb.Clone_STATE_SERVING)
	return nil, ErrOwnerCancelled
}

func (s *harnessSteps) Snapshot() ([]*pb.Agent, uint64, <-chan struct{}) {
	return []*pb.Agent{s.agent}, 1, nil
}

func (s *harnessSteps) Change(_ context.Context, _, _ [32]byte, change pb.ChangeAgentRequest_Change, _ int) (*pb.Agent, error) {
	if change != pb.ChangeAgentRequest_CHANGE_STOP {
		s.t.Fatal("unexpected change")
	}
	s.state(pb.Agent_STATE_STOPPED, pb.Clone_STATE_STOPPED)
	return s.agent, nil
}

func TestHarnessWorkflowResponseLoss(t *testing.T) {
	root, err := os.MkdirTemp("/private/tmp", "bk-harness-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	s := &harnessSteps{fakeAgents: newFakeAgents(), t: t, root: root, agent: servingAgent()}
	s.agent.Owner = testkit.NewSigner(t).Public
	f := authSetup(t)
	cfg := Config{Agents: s, OwnerService: s, Builder: s,
		Diagnostics: func(context.Context) (*pb.DiagnosticsReply, error) {
			return &pb.DiagnosticsReply{Recipes: []string{"c"}}, nil
		},
		Harness: &HarnessConfig{Root: root, Consent: func(context.Context, string) bool { s.consents++; return true }},
	}
	id := "abcdef0123456789"
	request := func(q *pb.HarnessRequest, state, phase string) *pb.HarnessReply {
		t.Helper()
		// A new controller takes over the same files after every request.
		c := control{cfg: cfg, auth: f.server}
		q.Header, q.OperationId = f.header(), id
		r, err := c.RunHarness(context.WithValue(f.ctx, roleKey{}, "codex"), q)
		if err != nil || r.State != state || r.Phase != phase {
			t.Fatalf("%s gave %s %s %s %v", q.Operation, r.GetState(), r.GetPhase(), r.GetReason(), err)
		}
		return r
	}
	input, expected := "xyz", "abc"
	build := &pb.HarnessRequest{Operation: "build", Language: "c", Source: "public", Route: "shift", Input: &input, Expected: &expected}
	first := request(build, "succeeded", "built")
	// Recover an older writer that completed both builds before the last
	// journal rename. The only permitted execution is the pinned test.
	path := filepath.Join(root, "codex", id, "state.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var prior harnessJob
	if json.Unmarshal(raw, &prior) != nil {
		t.Fatal("missing journal")
	}
	prior.Component, prior.Receipt, prior.Phase = "", "", "building"
	raw, _ = json.Marshal(prior)
	if os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("recovery fixture")
	}
	if recovered := request(build, "succeeded", "built"); !bytes.Equal(recovered.Receipt, first.Receipt) || s.tests != 1 {
		t.Fatal("wrong recovery")
	}
	request(build, "succeeded", "built")
	request(&pb.HarnessRequest{Operation: "deploy", Component: first.Component}, "pending_approval", "release_approval")
	resume := &pb.HarnessRequest{Operation: "resume", Component: first.Component}
	request(resume, "pending_approval", "activation_approval")
	live := request(resume, "succeeded", "serving")
	request(&pb.HarnessRequest{Operation: "status"}, "succeeded", "serving")
	if live.GetReply() != expected || live.GetServing() != 3 || !bytes.Equal(live.Activation, s.agent.Activation) {
		t.Fatal("unverified trial")
	}
	request(&pb.HarnessRequest{Operation: "stop", Release: live.Release}, "succeeded", "stopped")
	request(resume, "denied", "stopped")
	if s.builds != 1 || s.tests != 1 || s.consents != 3 || s.releases != 1 || s.activations != 1 || !slices.Equal(s.called(), []string{"prove", "query"}) {
		t.Fatal("replayed work or approval", s.called())
	}
}
