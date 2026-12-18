package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func agentPin(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func servingAgent() *v1.Agent {
	a := &v1.Agent{Id: agentPin(1), Name: "shift", State: v1.Agent_STATE_SERVING, Owner: agentPin(2), Component: agentPin(3),
		Release: agentPin(4), Activation: agentPin(5), Routes: []string{"shift"}, CreatedUnix: 1_800_000_000, ExpiresUnix: 1_800_003_600}
	for i := range 3 {
		a.Clones = append(a.Clones, &v1.Clone{Slot: uint32(i + 1), Provider: agentPin(byte(10 + i)), Spare: agentPin(byte(20 + i)), State: v1.Clone_STATE_SERVING})
	}
	return a
}

// fakeAgents records which operations reached the host.
type fakeAgents struct {
	mu      sync.Mutex
	calls   []string
	err     error
	cursor  uint64
	changed chan struct{}
}

func newFakeAgents() *fakeAgents { return &fakeAgents{cursor: 1, changed: make(chan struct{})} }

func (f *fakeAgents) record(op string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, op)
	return f.err
}

func (f *fakeAgents) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeAgents) bump() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cursor++
	close(f.changed)
	f.changed = make(chan struct{})
}

func (f *fakeAgents) Snapshot() ([]*v1.Agent, uint64, <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return []*v1.Agent{servingAgent()}, f.cursor, f.changed
}
func (f *fakeAgents) Prepare(context.Context, *v1.PrepareAgentRequest) (*v1.Agent, []byte, error) {
	a := servingAgent()
	a.State, a.Activation = v1.Agent_STATE_PREPARED, nil
	for _, c := range a.Clones {
		c.State = v1.Clone_STATE_STOPPED
	}
	return a, []byte("payload"), f.record("prepare")
}
func (f *fakeAgents) Enroll(context.Context, [32]byte, [32]byte, []byte) (*v1.Agent, error) {
	return servingAgent(), f.record("enroll")
}
func (f *fakeAgents) Prove(context.Context, [32]byte, [32]byte) ([32]byte, []byte, error) {
	return [32]byte(agentPin(5)), []byte("evidence"), f.record("prove")
}
func (f *fakeAgents) Activate(context.Context, [32]byte, [32]byte, []byte) (*v1.Agent, error) {
	return servingAgent(), f.record("activate")
}
func (f *fakeAgents) Change(_ context.Context, _, _ [32]byte, change v1.ChangeAgentRequest_Change, _ int) (*v1.Agent, error) {
	return servingAgent(), f.record(change.String())
}
func (f *fakeAgents) Follow(_ context.Context, _, _ [32]byte, follow, update string, built bool) (*v1.Agent, error) {
	return servingAgent(), f.record(fmt.Sprintf("follow %q %q %t", follow, update, built))
}
func (f *fakeAgents) Query(context.Context, [32]byte, [32]byte, string, []byte) (*v1.AgentAnswer, error) {
	return &v1.AgentAnswer{Activation: agentPin(5), Provider: agentPin(10), Slot: 1, Reply: []byte("abc")}, f.record("query")
}
func (f *fakeAgents) PlanData(_ context.Context, _, _ [32]byte, open bool) (*v1.AgentDataPlan, error) {
	plan := &v1.AgentDataPlan{Network: "wasm", Epoch: 1, IssuedUnix: 1_800_000_000, Holders: "-"}
	if open {
		plan.Holders = string(bytes.Repeat([]byte("ab"), 64))
	}
	return plan, f.record(fmt.Sprintf("plan %t", open))
}
func (f *fakeAgents) Data(_ context.Context, _, _ [32]byte, approval []byte) (*v1.Agent, error) {
	return servingAgent(), f.record(fmt.Sprintf("data %d", len(approval)))
}

type agentCall struct {
	method string
	msg    rpc.ControlRequest
	reads  bool
}

func agentCalls(h func() *v1.Header) []agentCall {
	target := func() (*v1.Header, []byte, []byte) { return h(), agentPin(1), agentPin(4) }
	change := func(c v1.ChangeAgentRequest_Change, slot uint32) *v1.ChangeAgentRequest {
		header, agent, release := target()
		return &v1.ChangeAgentRequest{Header: header, Agent: agent, Release: release, Change: c, Slot: slot}
	}
	header, agent, release := target()
	signed := &v1.SignedAgentRequest{Header: header, Agent: agent, Release: release, Approval: []byte{1}}
	header, agent, release = target()
	activation := &v1.SignedAgentRequest{Header: header, Agent: agent, Release: release, Approval: []byte{2}}
	header, agent, release = target()
	prove := &v1.AgentRequest{Header: header, Agent: agent, Release: release}
	header, agent, release = target()
	query := &v1.QueryAgentRequest{Header: header, Agent: agent, Release: release, Route: "shift", Input: []byte("xyz")}
	return []agentCall{
		{v1.Control_ListAgents_FullMethodName, &v1.StatusRequest{Header: h()}, true},
		{v1.Control_WatchAgents_FullMethodName, &v1.WatchRequest{Header: h()}, true},
		{v1.Control_PrepareAgent_FullMethodName, &v1.PrepareAgentRequest{Header: h(), Name: "shift", BuildDir: "/private/tmp/build",
			Component: agentPin(3), Receipt: agentPin(6), Owner: agentPin(2), Input: []byte("xyz"), Seconds: 60}, false},
		{v1.Control_EnrollAgent_FullMethodName, signed, false},
		{v1.Control_ProveAgent_FullMethodName, prove, false},
		{v1.Control_ActivateAgent_FullMethodName, activation, false},
		{v1.Control_ChangeAgent_FullMethodName, change(v1.ChangeAgentRequest_CHANGE_START, 0), false},
		{v1.Control_ChangeAgent_FullMethodName, change(v1.ChangeAgentRequest_CHANGE_STOP, 0), false},
		{v1.Control_ChangeAgent_FullMethodName, change(v1.ChangeAgentRequest_CHANGE_RESTART, 2), false},
		{v1.Control_ChangeAgent_FullMethodName, change(v1.ChangeAgentRequest_CHANGE_REMOVE, 0), false},
		{v1.Control_QueryAgent_FullMethodName, query, false},
	}
}

// Reading is for the CLI and the paired desktop. Every other agent method is
// for the CLI or the separate lifecycle key. Each method takes one message type.
func TestAgentMethodScope(t *testing.T) {
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		for _, c := range agentCalls(f.header) {
			if err := rpc.CheckRequest(c.msg); err != nil {
				t.Fatalf("fixture for %s is not a valid request", c.method)
			}
			f.sign(t, role, c.method, c.msg)
			g, err := f.server.authorize(f.ctx, c.method, c.msg)
			allowed := role == "cli" || (c.reads && role == "desktop") || (!c.reads && role == "lifecycle")
			if !allowed {
				if status.Code(err) != codes.PermissionDenied {
					t.Errorf("%s reached %s: %v", role, c.method, err)
				}
			} else if err != nil || g.role != role {
				t.Errorf("%s refused %s: %v", role, c.method, err)
			}
		}
	}
	// A proof for one agent method never authorizes a different message shape.
	for _, c := range []struct {
		method string
		msg    rpc.ControlRequest
	}{
		{v1.Control_ListAgents_FullMethodName, &v1.WatchRequest{Header: f.header()}},
		{v1.Control_WatchAgents_FullMethodName, &v1.StatusRequest{Header: f.header()}},
		{v1.Control_EnrollAgent_FullMethodName, &v1.AgentRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(4)}},
		{v1.Control_ProveAgent_FullMethodName, &v1.SignedAgentRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(4), Approval: []byte{1}}},
		{v1.Control_QueryAgent_FullMethodName, &v1.StatusRequest{Header: f.header()}},
	} {
		f.sign(t, "cli", c.method, c.msg)
		if _, err := f.server.authorize(f.ctx, c.method, c.msg); status.Code(err) != codes.PermissionDenied {
			t.Errorf("mismatched message accepted for %s: %v", c.method, err)
		}
	}
}

// The client refuses an out-of-scope call before it asks for a challenge, so
// no proof for it ever exists.
func TestAgentClientScope(t *testing.T) {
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
		for _, call := range agentCalls(func() *v1.Header { return c.Header("") }) {
			before := challenges
			_, err := c.authenticated(f.ctx, call.method, call.msg)
			allowed := role == "cli" || (call.reads && role == "desktop") || (!call.reads && role == "lifecycle")
			if allowed && err != nil {
				t.Errorf("%s could not sign %s: %v", role, call.method, err)
			}
			if !allowed && (status.Code(err) != codes.PermissionDenied || challenges != before) {
				t.Errorf("%s signed %s: %v", role, call.method, err)
			}
		}
	}
}

// A draining node takes on nothing new, but its owner can still stop,
// remove, list and ask the agents that already run.
func TestAgentDrainAndErrors(t *testing.T) {
	f := authSetup(t)
	ctx := context.WithValue(f.ctx, roleKey{}, "cli")
	invoke := func(c *control, call agentCall) error {
		var err error
		switch q := call.msg.(type) {
		case *v1.StatusRequest:
			_, err = c.ListAgents(ctx, q)
		case *v1.PrepareAgentRequest:
			_, err = c.PrepareAgent(ctx, q)
		case *v1.SignedAgentRequest:
			if call.method == v1.Control_EnrollAgent_FullMethodName {
				_, err = c.EnrollAgent(ctx, q)
			} else {
				_, err = c.ActivateAgent(ctx, q)
			}
		case *v1.AgentRequest:
			_, err = c.ProveAgent(ctx, q)
		case *v1.ChangeAgentRequest:
			_, err = c.ChangeAgent(ctx, q)
		case *v1.QueryAgentRequest:
			_, err = c.QueryAgent(ctx, q)
		default:
			t.Fatal("unexpected fixture")
		}
		return err
	}
	unary := func() []agentCall {
		var out []agentCall
		for _, call := range agentCalls(f.header) {
			if call.method != v1.Control_WatchAgents_FullMethodName {
				out = append(out, call)
			}
		}
		return out
	}

	c := &control{auth: f.server, halt: make(chan struct{})}
	for _, call := range unary() {
		if err := invoke(c, call); status.Code(err) != codes.Unimplemented {
			t.Errorf("%s on a node without agents: %v", call.method, err)
		}
	}

	host := newFakeAgents()
	c.cfg.Agents = host
	for _, call := range unary() {
		if err := invoke(c, call); err != nil {
			t.Errorf("%s refused on a ready node: %v", call.method, err)
		}
	}
	c.mu.Lock()
	c.draining = true
	c.mu.Unlock()
	host.calls = nil
	for _, call := range unary() {
		err := invoke(c, call)
		q, isChange := call.msg.(*v1.ChangeAgentRequest)
		keeps := call.reads || call.method == v1.Control_QueryAgent_FullMethodName ||
			isChange && (q.Change == v1.ChangeAgentRequest_CHANGE_STOP || q.Change == v1.ChangeAgentRequest_CHANGE_REMOVE)
		if keeps && err != nil {
			t.Errorf("draining node refused %s: %v", call.method, err)
		}
		if !keeps && err != unavailable {
			t.Errorf("draining node accepted %s: %v", call.method, err)
		}
	}
	want := []string{"CHANGE_STOP", "CHANGE_REMOVE", "query"}
	if got := host.called(); len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("refused work reached the host: %v", got)
	}

	// Host failures become fixed codes and never carry their local detail.
	c.draining = false
	query := agentCalls(f.header)[len(agentCalls(f.header))-1]
	for err, code := range map[error]codes.Code{
		ErrAgentMissing: codes.NotFound, ErrAgentInvalid: codes.InvalidArgument, ErrAgentState: codes.FailedPrecondition,
		ErrAgentBusy: codes.ResourceExhausted, ErrAgentTooLarge: codes.OutOfRange,
		errors.New("open /private/tmp/secret: denied"): codes.FailedPrecondition,
	} {
		host.err = err
		got := invoke(c, query)
		if status.Code(got) != code || bytes.Contains([]byte(status.Convert(got).Message()), []byte("secret")) {
			t.Errorf("host error %v became %v", err, got)
		}
	}
}

// A watch ends when its client leaves and returns its slot. It sends every
// change, and a halt ends it cleanly.
func TestWatchAgentsEndsWhenClientLeaves(t *testing.T) {
	f := authSetup(t)
	host := newFakeAgents()
	c := &control{cfg: Config{Agents: host}, auth: f.server, halt: make(chan struct{}), watches: make(chan struct{}, 1)}
	open := func(ctx context.Context) (<-chan *v1.AgentList, <-chan error) {
		req := &v1.WatchRequest{Header: f.header()}
		f.sign(t, "desktop", v1.Control_WatchAgents_FullMethodName, req)
		lists, done := make(chan *v1.AgentList, 8), make(chan error, 1)
		go func() {
			done <- c.WatchAgents(req, watchSink[v1.AgentList]{ctx: ctx, send: func(m *v1.AgentList) error {
				lists <- m
				return nil
			}})
		}()
		return lists, done
	}
	next := func(lists <-chan *v1.AgentList) *v1.AgentList {
		t.Helper()
		select {
		case l := <-lists:
			if rpc.CheckAgentReply(l) != nil || l.Generation != f.server.generation || l.Profile != f.server.profile {
				t.Fatal("invalid list")
			}
			return l
		case <-time.After(3 * time.Second):
			t.Fatal("no list")
		}
		return nil
	}
	ended := func(done <-chan error, want error) {
		t.Helper()
		select {
		case err := <-done:
			if !errors.Is(err, want) && err != want {
				t.Fatalf("watch ended with %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("watch outlived its client")
		}
		if len(c.watches) != 0 {
			t.Fatal("watch slot not returned")
		}
	}

	ctx, leave := context.WithCancel(f.ctx)
	lists, done := open(ctx)
	first := next(lists)
	host.bump()
	if second := next(lists); second.Cursor <= first.Cursor {
		t.Fatal("change not sent")
	}
	leave()
	ended(done, context.Canceled)

	// The slot is free again for the next client. A halting node ends it.
	lists, done = open(f.ctx)
	next(lists)
	close(c.halt)
	ended(done, nil)
}
