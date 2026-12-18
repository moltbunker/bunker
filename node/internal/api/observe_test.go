package api

import (
	"context"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/observe"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/testkit"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Every authenticated control call is one step, kept under the caller's
// request ID and its trace, with the code that the call ended with. A
// call that nobody vouches for is kept without the ID it claimed.
func TestControlCallSteps(t *testing.T) {
	const method = v1.Control_QueryAgent_FullMethodName
	f := authSetup(t)
	f.clock = testkit.NewClock(time.Now())
	f.server.now = f.clock.Now
	dir := filepath.Join(t.TempDir(), "logs")
	records := observe.Open(observe.Options{Service: "node", Dir: dir, All: true})
	c := &control{cfg: Config{Observe: records}, auth: f.server, halt: make(chan struct{})}
	info := &grpc.UnaryServerInfo{FullMethod: method}
	call := func(ctx context.Context, signed bool, handler grpc.UnaryHandler) string {
		t.Helper()
		q := &v1.QueryAgentRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(2), Route: "shift", Input: []byte("xyz")}
		if signed {
			f.sign(t, "cli", method, q)
		}
		_, _ = c.unary(ctx, q, info, handler)
		return q.Header.RequestId
	}
	fails := func(code codes.Code) grpc.UnaryHandler {
		return func(context.Context, any) (any, error) { return nil, status.Error(code, "no") }
	}
	short, cancel := context.WithTimeout(f.ctx, 50*time.Millisecond)
	defer cancel()
	want := map[string]string{
		call(f.ctx, true, func(context.Context, any) (any, error) { return &v1.AgentAnswer{}, nil }):             "ok",
		call(f.ctx, true, fails(codes.ResourceExhausted)):                                                        "ResourceExhausted",
		call(f.ctx, true, fails(codes.NotFound)):                                                                 "NotFound",
		call(short, true, func(ctx context.Context, _ any) (any, error) { <-ctx.Done(); return nil, ctx.Err() }): "DeadlineExceeded",
	}
	unsigned := call(f.ctx, false, fails(codes.Internal))
	records.Close()

	seen := map[string]bool{}
	for _, line := range observe.Stored(dir) {
		s, _ := observe.Read(line)
		if s.Name != "control.QueryAgent" {
			t.Fatal("another step:", s.Name)
		}
		if s.Request == "" {
			trace := observe.TraceOf(unsigned)
			if s.Outcome != "Unauthenticated" || s.Trace == hex.EncodeToString(trace[:]) {
				t.Errorf("the call that nobody vouched for: %+v", s)
			}
			seen[unsigned] = true
			continue
		}
		trace := observe.TraceOf(s.Request)
		if outcome, ok := want[s.Request]; !ok || s.Trace != hex.EncodeToString(trace[:]) || s.Parent != "" || s.Words["role"] != "cli" {
			t.Errorf("a step of another request: %+v", s)
		} else if s.Outcome != outcome {
			t.Errorf("a call that ended with %s was kept as %s", outcome, s.Outcome)
		}
		seen[s.Request] = true
	}
	if len(seen) != len(want)+1 {
		t.Fatalf("%d of %d calls kept", len(seen), len(want)+1)
	}
}

// The client names a failed request by the ID that the node kept it under.
func TestClientNamesItsLastRequest(t *testing.T) {
	c, f := snapshotClient(t, "cli")
	q := &v1.QueryAgentRequest{Header: c.Header(""), Agent: agentPin(1), Release: agentPin(2), Route: "shift", Input: []byte("xyz")}
	var sent string
	invoke := func(_ context.Context, _ string, req, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
		sent = req.(*v1.QueryAgentRequest).Header.RequestId
		return status.Error(codes.ResourceExhausted, ErrAgentBusy.Error())
	}
	err := c.unary(f.ctx, v1.Control_QueryAgent_FullMethodName, q, &v1.AgentAnswer{}, nil, invoke)
	if status.Code(err) != codes.ResourceExhausted || sent != q.Header.RequestId {
		t.Fatal(err, sent)
	}
	if c.LastRequest() != sent {
		t.Fatalf("the node kept request %s, and the client names %s", sent, c.LastRequest())
	}
}
