package rpc

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/proto"
)

func agentPin(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func agentFixture() *v1.Agent {
	a := &v1.Agent{Id: agentPin(1), Name: "shift", State: v1.Agent_STATE_SERVING, Owner: agentPin(2), Component: agentPin(3),
		Release: agentPin(4), Activation: agentPin(5), Routes: []string{"shift"}, CreatedUnix: 1_800_000_000, ExpiresUnix: 1_800_003_600}
	for i := range 3 {
		a.Clones = append(a.Clones, &v1.Clone{Slot: uint32(i + 1), Provider: agentPin(byte(10 + i)), Spare: agentPin(byte(20 + i)), State: v1.Clone_STATE_SERVING})
	}
	return a
}

func TestAgentRequestBounds(t *testing.T) {
	prepare := func(change func(*v1.PrepareAgentRequest)) *v1.PrepareAgentRequest {
		q := &v1.PrepareAgentRequest{Header: controlHeader(), Name: "shift", BuildDir: "/private/tmp/build", Component: agentPin(3),
			Receipt: agentPin(6), Owner: agentPin(2), Input: []byte("xyz"), Seconds: 3600}
		change(q)
		return q
	}
	restart := func(c v1.ChangeAgentRequest_Change, slot uint32) *v1.ChangeAgentRequest {
		return &v1.ChangeAgentRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4), Change: c, Slot: slot}
	}
	follow := func(c v1.ChangeAgentRequest_Change, follow, update string, built bool) *v1.ChangeAgentRequest {
		q := restart(c, 0)
		q.Follow, q.Update, q.Built = follow, update, built
		return q
	}
	newer := "github.com/a/b@" + strings.Repeat("b", 40)
	valid := []ControlRequest{
		prepare(func(*v1.PrepareAgentRequest) {}),
		// Following is turned on and off, and a newer version is noted.
		follow(v1.ChangeAgentRequest_CHANGE_FOLLOW, "main", "", false),
		follow(v1.ChangeAgentRequest_CHANGE_FOLLOW, "", "", false),
		follow(v1.ChangeAgentRequest_CHANGE_VERSION, "main", newer, true),
		follow(v1.ChangeAgentRequest_CHANGE_VERSION, "HEAD", newer, false),
		prepare(func(q *v1.PrepareAgentRequest) { q.Input = nil; q.Seconds = 1 }),
		// Memory is whole 64 KiB pages up to 4 GiB. Zero means the default.
		prepare(func(q *v1.PrepareAgentRequest) { q.MemoryBytes = 64 << 10 }),
		prepare(func(q *v1.PrepareAgentRequest) { q.MemoryBytes = 512 << 20 }),
		prepare(func(q *v1.PrepareAgentRequest) { q.MemoryBytes = 4 << 30 }),
		// One exact commit, with or without a folder in the repository.
		prepare(func(q *v1.PrepareAgentRequest) { q.Source = "github.com/moltbunker/prover@" + strings.Repeat("a1", 20) }),
		prepare(func(q *v1.PrepareAgentRequest) {
			q.Source = "github.com/a/b.c@" + strings.Repeat("0", 40) + "/agents/prover"
		}),
		restart(v1.ChangeAgentRequest_CHANGE_STOP, 0),
		restart(v1.ChangeAgentRequest_CHANGE_RESTART, 3),
		&v1.SignedAgentRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4), Approval: []byte{1}},
		&v1.QueryAgentRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4), Route: "shift"},
	}
	for _, q := range valid {
		if CheckRequest(q) != nil {
			t.Errorf("refused valid %T", q)
		}
	}
	invalid := []ControlRequest{
		prepare(func(q *v1.PrepareAgentRequest) { q.Name = "Shift" }),
		// A branch name, a short or upper-case commit, another host and a
		// folder that climbs out are not one exact version.
		prepare(func(q *v1.PrepareAgentRequest) { q.Source = "github.com/a/b@main" }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Source = "github.com/a/b@" + strings.Repeat("a", 39) }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Source = "github.com/a/b@" + strings.Repeat("A", 40) }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Source = "example.com/a/b@" + strings.Repeat("a", 40) }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Source = "github.com/a/b@" + strings.Repeat("a", 40) + "/../x" }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Source = "github.com/a/..@" + strings.Repeat("a", 40) }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Source = "github.com/a/b@" + strings.Repeat("a", 40) + "\n" }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Name = "../shift" }),
		prepare(func(q *v1.PrepareAgentRequest) { q.BuildDir = "build" }),
		prepare(func(q *v1.PrepareAgentRequest) { q.BuildDir = "/private/tmp/../etc" }),
		prepare(func(q *v1.PrepareAgentRequest) { q.BuildDir = "/" + strings.Repeat("a", 1024) }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Owner = make([]byte, 32) }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Receipt = agentPin(6)[:31] }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Seconds = 0 }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Seconds = 366*24*3600 + 1 }),
		prepare(func(q *v1.PrepareAgentRequest) { q.Input = make([]byte, 1025) }),
		prepare(func(q *v1.PrepareAgentRequest) { q.MemoryBytes = 1 }),
		prepare(func(q *v1.PrepareAgentRequest) { q.MemoryBytes = 512<<20 + 1 }),
		prepare(func(q *v1.PrepareAgentRequest) { q.MemoryBytes = 4<<30 + 64<<10 }),
		prepare(func(q *v1.PrepareAgentRequest) { q.MemoryBytes = ^uint64(0) &^ (64<<10 - 1) }),
		restart(v1.ChangeAgentRequest_CHANGE_UNSPECIFIED, 0),
		follow(v1.ChangeAgentRequest_CHANGE_FOLLOW, "main", newer, false),
		follow(v1.ChangeAgentRequest_CHANGE_FOLLOW, "main", "", true),
		follow(v1.ChangeAgentRequest_CHANGE_FOLLOW, strings.Repeat("m", 101), "", false),
		follow(v1.ChangeAgentRequest_CHANGE_VERSION, "", newer, true),
		follow(v1.ChangeAgentRequest_CHANGE_VERSION, "main", "", true),
		follow(v1.ChangeAgentRequest_CHANGE_VERSION, "main", "github.com/a/b@main", true),
		follow(v1.ChangeAgentRequest_CHANGE_STOP, "main", "", false),
		follow(v1.ChangeAgentRequest_CHANGE_REMOVE, "", newer, false),
		follow(v1.ChangeAgentRequest_CHANGE_START, "", "", true),
		restart(v1.ChangeAgentRequest_CHANGE_RESTART, 0),
		restart(v1.ChangeAgentRequest_CHANGE_RESTART, 4),
		restart(v1.ChangeAgentRequest_CHANGE_STOP, 2),
		&v1.ChangeAgentRequest{Header: controlHeader(), Agent: agentPin(1), Change: v1.ChangeAgentRequest_CHANGE_STOP},
		&v1.SignedAgentRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4)},
		&v1.SignedAgentRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4), Approval: make([]byte, maxAgentApproval+1)},
		&v1.AgentRequest{Header: controlHeader(), Agent: make([]byte, 32), Release: agentPin(4)},
		&v1.QueryAgentRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4), Route: "../shift"},
		&v1.QueryAgentRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4), Route: "shift", Input: make([]byte, maxAgentInput+1)},
	}
	for i, q := range invalid {
		if CheckRequest(q) == nil {
			t.Errorf("accepted invalid request %d (%T)", i, q)
		}
	}
}

// A snapshot can never claim more than its clones show.
func TestAgentSnapshotAgreesWithClones(t *testing.T) {
	if err := CheckAgent(agentFixture()); err != nil {
		t.Fatal("refused a serving agent")
	}
	clones := func(a *v1.Agent, s v1.Clone_State) {
		for _, c := range a.Clones {
			c.State = s
		}
	}
	for name, change := range map[string]func(*v1.Agent){
		"serving without activation": func(a *v1.Agent) { a.Activation = nil },
		"serving with a clone down":  func(a *v1.Agent) { a.Clones[1].State = v1.Clone_STATE_CHECKING },
		"ready after activation":     func(a *v1.Agent) { a.State = v1.Agent_STATE_READY; clones(a, v1.Clone_STATE_READY) },
		"prepared with activation":   func(a *v1.Agent) { a.State = v1.Agent_STATE_PREPARED; clones(a, v1.Clone_STATE_STOPPED) },
		"stopped while running":      func(a *v1.Agent) { a.State = v1.Agent_STATE_STOPPED },
		"degraded while all stopped": func(a *v1.Agent) { a.State = v1.Agent_STATE_DEGRADED; clones(a, v1.Clone_STATE_STOPPED) },
		"provider is the owner":      func(a *v1.Agent) { a.Clones[0].Provider = agentPin(2) },
		"shared provider":            func(a *v1.Agent) { a.Clones[2].Spare = agentPin(10) },
		"replacement without spare":  func(a *v1.Agent) { a.Clones[0].Spare, a.Clones[0].Replacement = nil, true },
		"slots out of order":         func(a *v1.Agent) { a.Clones[0].Slot, a.Clones[1].Slot = 2, 1 },
		"two clones":                 func(a *v1.Agent) { a.Clones = a.Clones[:2] },
		"lease past the run":         func(a *v1.Agent) { a.Clones[0].LeaseUnix = a.ExpiresUnix + 1 },
		"lease of a stopped clone": func(a *v1.Agent) {
			a.State, a.Clones[1].State, a.Clones[1].LeaseUnix = v1.Agent_STATE_STARTING, v1.Clone_STATE_REPLACING, a.ExpiresUnix
		},
		"duplicate route":        func(a *v1.Agent) { a.Routes = []string{"shift", "shift"} },
		"expiry before creation": func(a *v1.Agent) { a.ExpiresUnix = a.CreatedUnix },
		"bad name":               func(a *v1.Agent) { a.Name = "a b" },
		"unknown state":          func(a *v1.Agent) { a.State = v1.Agent_STATE_UNSPECIFIED },
	} {
		a := agentFixture()
		change(a)
		if CheckAgent(a) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	// A list must not repeat an agent, and the codec refuses it on decode.
	list := &v1.AgentList{Profile: "lab", Generation: 1, Cursor: 1, Agents: []*v1.Agent{agentFixture(), agentFixture()}}
	if CheckAgentReply(list) == nil {
		t.Fatal("accepted a repeated agent")
	}
	raw, err := proto.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	if (controlCodec{}).Unmarshal(mem.BufferSlice{mem.SliceBuffer(raw)}, &v1.AgentList{}) == nil {
		t.Fatal("decoded a repeated agent")
	}
}

// An answer from a clone may carry up to 256 KiB, and no more.
func TestAgentAnswerReplyLimit(t *testing.T) {
	answer := func(n int) *v1.AgentAnswer {
		return &v1.AgentAnswer{RequestId: "id", Agent: agentPin(1), Release: agentPin(4), Activation: agentPin(5),
			Provider: agentPin(10), Slot: 1, Reply: make([]byte, n)}
	}
	for _, n := range []int{0, 64<<10 + 1, 256 << 10} {
		if CheckAgentReply(answer(n)) != nil {
			t.Errorf("refused a %d byte answer", n)
		}
	}
	if CheckAgentReply(answer(256<<10+1)) == nil {
		t.Fatal("accepted an answer over 256 KiB")
	}
}

// Replies are bound to the exact request: draft to its digest, and every
// target reply to the request ID, agent and release that were asked for.
func TestAgentReplyBinding(t *testing.T) {
	req := &v1.PrepareAgentRequest{Header: controlHeader(), Name: "shift", BuildDir: "/private/tmp/build", Component: agentPin(3),
		Receipt: agentPin(6), Owner: agentPin(2), Seconds: 60}
	payload := []byte("release payload")
	draft := func() *v1.PreparedAgent {
		a := agentFixture()
		a.State, a.Activation = v1.Agent_STATE_PREPARED, nil
		for _, c := range a.Clones {
			c.State = v1.Clone_STATE_STOPPED
		}
		digest := sha256.Sum256(payload)
		a.Release = digest[:]
		return &v1.PreparedAgent{RequestId: "id", Agent: a, ReleasePayload: bytes.Clone(payload)}
	}
	if CheckPreparedAgent(req, draft()) != nil {
		t.Fatal("refused a matching draft")
	}
	for name, change := range map[string]func(*v1.PreparedAgent){
		"other payload":   func(r *v1.PreparedAgent) { r.ReleasePayload[0] ^= 1 },
		"other owner":     func(r *v1.PreparedAgent) { r.Agent.Owner = agentPin(9) },
		"other component": func(r *v1.PreparedAgent) { r.Agent.Component = agentPin(9) },
		"other name":      func(r *v1.PreparedAgent) { r.Agent.Name = "other" },
		"other source":    func(r *v1.PreparedAgent) { r.Agent.Source = "github.com/a/b@" + strings.Repeat("a", 40) },
		"other request":   func(r *v1.PreparedAgent) { r.RequestId = "other" },
		"not a draft":     func(r *v1.PreparedAgent) { r.Agent.State = v1.Agent_STATE_STOPPED },
	} {
		r := draft()
		change(r)
		if CheckPreparedAgent(req, r) == nil {
			t.Errorf("accepted draft with %s", name)
		}
	}
	target := &v1.AgentRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4)}
	if CheckAgentTarget(target, "id", agentPin(1), agentPin(4)) != nil {
		t.Fatal("refused matching reply")
	}
	if CheckAgentTarget(target, "id", agentPin(1), agentPin(7)) == nil || CheckAgentTarget(target, "id", agentPin(8), agentPin(4)) == nil ||
		CheckAgentTarget(target, "other", agentPin(1), agentPin(4)) == nil {
		t.Fatal("accepted a reply for another agent, release or request")
	}
}

// A clone's problem explains why it is not up. It never appears beside a
// clone that is up or stopped, and only known problems are accepted.
func TestAgentCloneProblem(t *testing.T) {
	degraded := func(s v1.Clone_State, p v1.Clone_Problem) *v1.Agent {
		a := agentFixture()
		a.State = v1.Agent_STATE_DEGRADED
		a.Clones[0].State, a.Clones[0].Problem = s, p
		return a
	}
	for n := range v1.Clone_State_name {
		s := v1.Clone_State(n)
		if s == v1.Clone_STATE_UNSPECIFIED || s == v1.Clone_STATE_SERVING {
			continue
		}
		down := s == v1.Clone_STATE_STARTING || s == v1.Clone_STATE_REPLACING || s == v1.Clone_STATE_FAILED
		if CheckAgent(degraded(s, v1.Clone_PROBLEM_UNSPECIFIED)) != nil {
			t.Errorf("refused a %s clone without a problem", s)
		}
		for _, p := range []v1.Clone_Problem{v1.Clone_PROBLEM_CAPACITY, v1.Clone_PROBLEM_OTHER} {
			if err := CheckAgent(degraded(s, p)); (err == nil) != down {
				t.Errorf("%s clone with %s: %v", s, p, err)
			}
		}
	}
	a := agentFixture()
	a.Clones[2].Problem = v1.Clone_PROBLEM_OTHER
	if CheckAgent(a) == nil {
		t.Error("accepted a problem on a serving clone")
	}
	stopped := agentFixture()
	stopped.State = v1.Agent_STATE_STOPPED
	for _, c := range stopped.Clones {
		c.State = v1.Clone_STATE_STOPPED
	}
	stopped.Clones[1].Problem = v1.Clone_PROBLEM_CAPACITY
	if CheckAgent(stopped) == nil {
		t.Error("accepted a problem on a stopped agent")
	}
	// An unknown number survives proto decoding, so the reply check must
	// refuse it, also on a failed clone.
	unknown := degraded(v1.Clone_STATE_FAILED, v1.Clone_Problem(9))
	if CheckAgent(unknown) == nil {
		t.Fatal("accepted an unknown problem")
	}
	raw, err := proto.Marshal(&v1.AgentList{Profile: "lab", Generation: 1, Cursor: 1, Agents: []*v1.Agent{unknown}})
	if err != nil {
		t.Fatal(err)
	}
	if (controlCodec{}).Unmarshal(mem.BufferSlice{mem.SliceBuffer(raw)}, &v1.AgentList{}) == nil {
		t.Fatal("decoded an unknown problem")
	}
	known := degraded(v1.Clone_STATE_FAILED, v1.Clone_PROBLEM_CAPACITY)
	if raw, err = proto.Marshal(&v1.AgentList{Profile: "lab", Generation: 1, Cursor: 1, Agents: []*v1.Agent{known}}); err != nil {
		t.Fatal(err)
	}
	var list v1.AgentList
	if err := (controlCodec{}).Unmarshal(mem.BufferSlice{mem.SliceBuffer(raw)}, &list); err != nil ||
		list.Agents[0].Clones[0].Problem != v1.Clone_PROBLEM_CAPACITY {
		t.Fatal("lost a capacity problem", err)
	}
}

func TestAgentFollowState(t *testing.T) {
	live := "github.com/a/b@" + strings.Repeat("a", 40) + "/one"
	next := "github.com/a/b@" + strings.Repeat("b", 40) + "/one"
	for _, c := range []struct {
		source, follow, update string
		built, want            bool
	}{
		{"", "", "", false, true},
		{live, "", "", false, true},
		{live, "main", "", false, true},
		{live, "HEAD", next, true, true},
		{live, "v1.2_x", next, false, true},
		{"", "main", "", false, false},                             // a local folder follows nothing
		{live, "", next, false, false},                             // a version without following
		{live, "", "", true, false},                                // built, but what
		{live, "main", "", true, false},                            // built, but what
		{live, "feature/x", "", false, false},                      // a branch with a slash
		{live, strings.Repeat("c", 40), "", false, false},          // one commit never changes
		{live, "a..b", "", false, false},                           // climbs
		{live, "main", live, true, false},                          // the running version is not newer
		{live, "main", "github.com/a/c@" + next[15:], true, false}, // another repository
		{live, "main", next[:len(next)-3] + "two", true, false},    // another folder
		{live, "main", next + "/more", true, false},                // a deeper folder
		{live, "main", "github.com/a/b@main/one", true, false},     // no exact commit
	} {
		if got := ValidAgentFollow(c.source, c.follow, c.update, c.built); got != c.want {
			t.Errorf("follow %q of %q with %q, built %t: %t", c.follow, c.source, c.update, c.built, got)
		}
	}
	// A list can't show a newer version that the checks would refuse.
	a := agentFixture()
	a.Source, a.Follow, a.Update, a.UpdateBuilt = live, "main", next, true
	if CheckAgent(a) != nil {
		t.Fatal("refused a followed agent")
	}
	a.Update = live
	if CheckAgent(a) == nil {
		t.Fatal("accepted the running version as a newer one")
	}
}
