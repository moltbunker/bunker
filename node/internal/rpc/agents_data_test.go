package rpc

import (
	"math"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

// Only CHANGE_DATA carries the signer's answer, of 1 to 1024 bytes, and it
// carries nothing else.
func TestAgentDataRequestBounds(t *testing.T) {
	change := func(c v1.ChangeAgentRequest_Change, approval []byte, edit func(*v1.ChangeAgentRequest)) *v1.ChangeAgentRequest {
		q := &v1.ChangeAgentRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4), Change: c, Approval: approval}
		if edit != nil {
			edit(q)
		}
		return q
	}
	data := v1.ChangeAgentRequest_CHANGE_DATA
	valid := []ControlRequest{
		change(data, []byte{1}, nil),
		change(data, make([]byte, 1024), nil),
		&v1.AgentDataRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4), Open: true},
		&v1.AgentDataRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4)},
	}
	for i, q := range valid {
		if err := CheckRequest(q); err != nil {
			t.Errorf("refused valid request %d (%T): %v", i, q, err)
		}
	}
	invalid := []ControlRequest{
		change(data, nil, nil),
		change(data, []byte{}, nil),
		change(data, make([]byte, 1025), nil),
		change(data, []byte{1}, func(q *v1.ChangeAgentRequest) { q.Slot = 1 }),
		change(data, []byte{1}, func(q *v1.ChangeAgentRequest) { q.Follow = "main" }),
		change(data, []byte{1}, func(q *v1.ChangeAgentRequest) { q.Built = true }),
		change(data, []byte{1}, func(q *v1.ChangeAgentRequest) { q.Release = nil }),
		change(v1.ChangeAgentRequest_CHANGE_START, []byte{1}, nil),
		change(v1.ChangeAgentRequest_CHANGE_STOP, []byte{1}, nil),
		change(v1.ChangeAgentRequest_CHANGE_REMOVE, []byte{1}, nil),
		change(v1.ChangeAgentRequest_CHANGE_RESTART, []byte{1}, func(q *v1.ChangeAgentRequest) { q.Slot = 1 }),
		change(v1.ChangeAgentRequest_CHANGE_FOLLOW, []byte{1}, func(q *v1.ChangeAgentRequest) { q.Follow = "main" }),
		change(v1.ChangeAgentRequest_CHANGE_VERSION, []byte{1}, func(q *v1.ChangeAgentRequest) {
			q.Follow, q.Update = "main", "github.com/a/b@"+strings.Repeat("b", 40)
		}),
		&v1.AgentDataRequest{Header: controlHeader(), Agent: make([]byte, 32), Release: agentPin(4), Open: true},
		&v1.AgentDataRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4)[:31]},
	}
	for i, q := range invalid {
		if CheckRequest(q) == nil {
			t.Errorf("accepted invalid request %d (%T)", i, q)
		}
	}
}

// A snapshot never shows more holders or confirmations than nodes, nor a
// record for an agent without nodes.
func TestAgentDataSnapshot(t *testing.T) {
	type counts struct {
		epoch                uint64
		holders, told, nodes uint32
	}
	with := func(c counts) *v1.Agent {
		a := agentFixture()
		a.DataEpoch, a.DataHolders, a.DataTold, a.DataNodes = c.epoch, c.holders, c.told, c.nodes
		return a
	}
	for _, c := range []counts{{0, 0, 0, 0}, {0, 0, 0, 4}, {1, 4, 4, 4}, {2, 0, 3, 4}, {1, 0, 0, 4}, {7, 4, 6, 6}, {math.MaxInt64, 1, 1, 1}} {
		if err := CheckAgent(with(c)); err != nil {
			t.Errorf("refused %+v: %v", c, err)
		}
	}
	for _, c := range []counts{
		{1, 4, 0, 3}, // more holders than nodes
		{1, 0, 5, 4}, // more confirmations than nodes
		{0, 1, 0, 4}, // holders before any record
		{0, 0, 1, 4}, // confirmations before any record
		{1, 0, 0, 0}, // a record for an agent without nodes
		{0, 0, 0, 7}, // more nodes than an agent has
		{1, 5, 0, 6}, // more holders than a record names
		{math.MaxInt64 + 1, 0, 0, 4},
	} {
		if CheckAgent(with(c)) == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

// The plan is what the signer reads: a network, an epoch, a time, and the
// holders as lowercase hex boxes or "-".
func TestAgentDataPlanShape(t *testing.T) {
	box := strings.Repeat("0f", 32)
	plan := func(edit func(*v1.AgentDataPlan)) *v1.AgentDataPlan {
		p := &v1.AgentDataPlan{RequestId: "id", Network: "wasm", Epoch: 1, IssuedUnix: 1_800_000_000, Holders: "-"}
		if edit != nil {
			edit(p)
		}
		return p
	}
	for i, p := range []*v1.AgentDataPlan{
		plan(nil),
		plan(func(p *v1.AgentDataPlan) { p.Holders = box }),
		plan(func(p *v1.AgentDataPlan) { p.Holders = strings.Repeat(box, 4) }),
		plan(func(p *v1.AgentDataPlan) { p.Epoch = math.MaxInt64 }),
	} {
		if err := CheckAgentReply(p); err != nil {
			t.Errorf("refused plan %d: %v", i, err)
		}
	}
	for name, edit := range map[string]func(*v1.AgentDataPlan){
		"no holders":      func(p *v1.AgentDataPlan) { p.Holders = "" },
		"two dashes":      func(p *v1.AgentDataPlan) { p.Holders = "--" },
		"a short box":     func(p *v1.AgentDataPlan) { p.Holders = box[:62] },
		"half a box more": func(p *v1.AgentDataPlan) { p.Holders = box + box[:32] },
		"five boxes":      func(p *v1.AgentDataPlan) { p.Holders = strings.Repeat(box, 5) },
		"upper case":      func(p *v1.AgentDataPlan) { p.Holders = strings.ToUpper(box) },
		"not hex":         func(p *v1.AgentDataPlan) { p.Holders = strings.Repeat("g", 64) },
		"a dash and box":  func(p *v1.AgentDataPlan) { p.Holders = "-" + box[1:] },
		"no epoch":        func(p *v1.AgentDataPlan) { p.Epoch = 0 },
		"huge epoch":      func(p *v1.AgentDataPlan) { p.Epoch = math.MaxInt64 + 1 },
		"no time":         func(p *v1.AgentDataPlan) { p.IssuedUnix = 0 },
		"far time":        func(p *v1.AgentDataPlan) { p.IssuedUnix = maxAgentExpiryUnix + 1 },
		"no network":      func(p *v1.AgentDataPlan) { p.Network = "" },
		"bad network":     func(p *v1.AgentDataPlan) { p.Network = "a b" },
		"long network":    func(p *v1.AgentDataPlan) { p.Network = strings.Repeat("n", 33) },
		"no request":      func(p *v1.AgentDataPlan) { p.RequestId = "" },
	} {
		if CheckAgentReply(plan(edit)) == nil {
			t.Errorf("accepted a plan with %s", name)
		}
	}
	// The biggest plan fits the control message limit.
	big := plan(func(p *v1.AgentDataPlan) {
		p.RequestId, p.Network, p.Holders = strings.Repeat("r", 128), strings.Repeat("n", 32), strings.Repeat(box, 4)
	})
	if CheckAgentReply(big) != nil {
		t.Fatal("refused the biggest plan")
	}
	// The biggest plan and the biggest signed answer cross the wire.
	change := &v1.ChangeAgentRequest{Header: controlHeader(), Agent: agentPin(1), Release: agentPin(4),
		Change: v1.ChangeAgentRequest_CHANGE_DATA, Approval: make([]byte, 1024)}
	change.Header.RequestId = strings.Repeat("r", 128)
	for _, m := range []proto.Message{big, change} {
		raw, err := controlCodec{}.Marshal(m)
		if err != nil {
			t.Fatalf("%T does not fit: %v", m, err)
		}
		back := m.ProtoReflect().New().Interface()
		if err := DecodeControl(raw.Materialize(), back); err != nil || !proto.Equal(back, m) {
			t.Fatalf("%T changed on the wire: %v", m, err)
		}
		raw.Free()
	}
}
