package api

import (
	"crypto/rand"
	"strings"
	"testing"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func dataCalls(h func() *v1.Header) []agentCall {
	plan := func(open bool) *v1.AgentDataRequest {
		return &v1.AgentDataRequest{Header: h(), Agent: agentPin(1), Release: agentPin(4), Open: open}
	}
	return []agentCall{
		{v1.Control_PlanAgentData_FullMethodName, plan(true), false},
		{v1.Control_PlanAgentData_FullMethodName, plan(false), false},
		{v1.Control_ChangeAgent_FullMethodName, &v1.ChangeAgentRequest{Header: h(), Agent: agentPin(1), Release: agentPin(4),
			Change: v1.ChangeAgentRequest_CHANGE_DATA, Approval: []byte{1, 2, 3}}, false},
	}
}

// Planning and storing who holds an agent's data key is for the CLI and the
// lifecycle key. The paired desktop only reads.
func TestAgentDataScope(t *testing.T) {
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		for _, c := range dataCalls(f.header) {
			if err := rpc.CheckRequest(c.msg); err != nil {
				t.Fatalf("fixture for %s is not a valid request: %v", c.method, err)
			}
			f.sign(t, role, c.method, c.msg)
			g, err := f.server.authorize(f.ctx, c.method, c.msg)
			if role == "desktop" {
				if status.Code(err) != codes.PermissionDenied {
					t.Errorf("desktop reached %s: %v", c.method, err)
				}
			} else if err != nil || g.role != role {
				t.Errorf("%s refused %s: %v", role, c.method, err)
			}
		}
	}
	// A proof for the plan never authorizes another message shape, and the
	// plan's message never rides on another agent method.
	for _, c := range []struct {
		method string
		msg    rpc.ControlRequest
	}{
		{v1.Control_PlanAgentData_FullMethodName, &v1.AgentRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(4)}},
		{v1.Control_PlanAgentData_FullMethodName, &v1.ChangeAgentRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(4), Change: v1.ChangeAgentRequest_CHANGE_STOP}},
		{v1.Control_ChangeAgent_FullMethodName, &v1.AgentDataRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(4), Open: true}},
		{v1.Control_ProveAgent_FullMethodName, &v1.AgentDataRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(4)}},
	} {
		f.sign(t, "cli", c.method, c.msg)
		if _, err := f.server.authorize(f.ctx, c.method, c.msg); status.Code(err) != codes.PermissionDenied {
			t.Errorf("mismatched message accepted for %s (%T): %v", c.method, c.msg, err)
		}
	}

	// The client refuses before it asks for a challenge.
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		c, f := snapshotClient(t, role)
		challenges := 0
		transport := c.ControlClient.(challengeTransport)
		reply := transport.reply
		transport.reply = func(req *v1.ChallengeRequest) *v1.ChallengeResponse {
			challenges++
			return reply(req)
		}
		c.ControlClient = transport
		for _, call := range dataCalls(func() *v1.Header { return c.Header("") }) {
			before := challenges
			_, err := c.authenticated(f.ctx, call.method, call.msg)
			if role != "desktop" && err != nil {
				t.Errorf("%s could not sign %s: %v", role, call.method, err)
			}
			if role == "desktop" && (status.Code(err) != codes.PermissionDenied || challenges != before) {
				t.Errorf("desktop signed %s: %v", call.method, err)
			}
		}
	}
}

// The plan and the signed answer reach the host as asked. A draining node
// still lets its owner take the key back, and plans nothing new.
func TestAgentDataControl(t *testing.T) {
	f := authSetup(t)
	ctx := f.ctx
	host := newFakeAgents()
	c := &control{cfg: Config{Agents: host}, auth: f.server, halt: make(chan struct{})}
	open := &v1.AgentDataRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(4), Open: true}
	back := &v1.AgentDataRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(4)}
	change := &v1.ChangeAgentRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(4), Change: v1.ChangeAgentRequest_CHANGE_DATA,
		Approval: []byte("signed answer")}
	plan, err := c.PlanAgentData(ctx, open)
	if err != nil || plan.RequestId != open.Header.RequestId || rpc.CheckAgentReply(plan) != nil {
		t.Fatal("plan", plan, err)
	}
	if _, err := c.PlanAgentData(ctx, back); err != nil {
		t.Fatal("take-back plan", err)
	}
	if reply, err := c.ChangeAgent(ctx, change); err != nil || rpc.CheckAgentReply(reply) != nil {
		t.Fatal("data", err)
	}
	c.draining = true
	if _, err := c.PlanAgentData(ctx, open); err != unavailable {
		t.Fatal("a draining node planned to give the key out:", err)
	}
	if _, err := c.PlanAgentData(ctx, back); err != nil {
		t.Fatal("a draining node refused to plan a take-back:", err)
	}
	if _, err := c.ChangeAgent(ctx, change); err != nil {
		t.Fatal("a draining node refused the signed answer:", err)
	}
	want := []string{"plan true", "plan false", "data 13", "plan false", "data 13"}
	if got := host.called(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("host calls %v", got)
	}
	// The two new refusals are fixed codes.
	c.draining = false
	for err, code := range map[error]codes.Code{ErrAgentLocal: codes.FailedPrecondition, ErrAgentTrust: codes.FailedPrecondition,
		ErrAgentNode: codes.ResourceExhausted, ErrAgentState: codes.FailedPrecondition} {
		host.err = err
		if _, got := c.PlanAgentData(ctx, open); status.Code(got) != code || status.Convert(got).Message() != err.Error() {
			t.Errorf("plan error %v became %v", err, got)
		}
		if _, got := c.ChangeAgent(ctx, change); status.Code(got) != code {
			t.Errorf("data error %v became %v", err, got)
		}
	}
	c.cfg.Agents = nil
	if _, err := c.PlanAgentData(ctx, open); status.Code(err) != codes.Unimplemented {
		t.Fatal("a node without agents planned:", err)
	}
}

// The client takes a plan only for its own request, in the shape the
// signer reads, and never one that names holders for a take-back.
func TestAgentDataPlanBinding(t *testing.T) {
	c := &Client{}
	h := &v1.Header{Major: rpc.Major, Profile: "p", RequestId: "req"}
	open := &v1.AgentDataRequest{Header: h, Agent: agentPin(1), Release: agentPin(4), Open: true}
	back := &v1.AgentDataRequest{Header: h, Agent: agentPin(1), Release: agentPin(4)}
	box := strings.Repeat("ab", 32)
	plan := func(change func(*v1.AgentDataPlan)) *v1.AgentDataPlan {
		p := &v1.AgentDataPlan{RequestId: "req", Network: "wasm", Epoch: 2, IssuedUnix: 1_800_000_000, Holders: "-"}
		if change != nil {
			change(p)
		}
		return p
	}
	for _, ok := range []struct {
		req  rpc.ControlRequest
		plan *v1.AgentDataPlan
	}{
		{back, plan(nil)},
		{open, plan(func(p *v1.AgentDataPlan) { p.Holders = strings.Repeat(box, 4) })},
		{open, plan(func(p *v1.AgentDataPlan) { p.Holders = box })},
	} {
		if c.checkAgentCall(1, ok.req, ok.plan) != nil {
			t.Errorf("refused a matching plan %v", ok.plan)
		}
	}
	for name, bad := range map[string]struct {
		req  rpc.ControlRequest
		plan *v1.AgentDataPlan
	}{
		"take-back naming holders": {back, plan(func(p *v1.AgentDataPlan) { p.Holders = box })},
		"another request":          {open, plan(func(p *v1.AgentDataPlan) { p.RequestId = "other"; p.Holders = box })},
		"five holders":             {open, plan(func(p *v1.AgentDataPlan) { p.Holders = strings.Repeat(box, 5) })},
		"upper-case holders":       {open, plan(func(p *v1.AgentDataPlan) { p.Holders = strings.ToUpper(box) })},
		"no epoch":                 {back, plan(func(p *v1.AgentDataPlan) { p.Epoch = 0 })},
		"another request type":     {&v1.AgentRequest{Header: h, Agent: agentPin(1), Release: agentPin(4)}, plan(nil)},
	} {
		if c.checkAgentCall(1, bad.req, bad.plan) == nil {
			t.Errorf("took a plan with %s", name)
		}
	}
}
