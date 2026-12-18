package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestOwnerScope(t *testing.T) {
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		decision := func() *v1.OwnerAgentRequest {
			return &v1.OwnerAgentRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(2), Owner: agentPin(3), Decision: agentPin(4)}
		}
		for _, call := range []agentCall{
			{v1.Control_OpenOwner_FullMethodName, &v1.OpenOwnerRequest{Header: f.header(), Action: v1.OpenOwnerRequest_ACTION_SETUP}, false},
			{v1.Control_ApproveAgentRelease_FullMethodName, decision(), false},
			{v1.Control_ApproveAgentActivation_FullMethodName, decision(), false},
		} {
			if err := rpc.CheckRequest(call.msg); err != nil {
				t.Fatal(err)
			}
			f.sign(t, role, call.method, call.msg)
			g, err := f.server.authorize(f.ctx, call.method, call.msg)
			if role == "desktop" {
				if status.Code(err) != codes.PermissionDenied {
					t.Errorf("desktop reached %s: %v", call.method, err)
				}
				continue
			}
			if err != nil || g.role != role {
				t.Errorf("%s refused %s: %v", role, call.method, err)
			}
			if _, err := f.server.authorize(f.ctx, call.method, call.msg); status.Code(err) != codes.Unauthenticated {
				t.Errorf("replayed owner request: %v", err)
			}
		}
		q := decision()
		f.sign(t, role, v1.Control_ApproveAgentRelease_FullMethodName, q)
		if _, err := f.server.authorize(f.ctx, v1.Control_ApproveAgentActivation_FullMethodName, q); status.Code(err) != codes.Unauthenticated {
			t.Errorf("release proof allowed activation: %v", err)
		}
	}
}

type testOwner struct {
	OwnerService
	key   [32]byte
	err   error
	calls int
}

func (s *testOwner) Open(context.Context, *v1.OpenOwnerRequest) ([32]byte, error) {
	s.calls++
	return s.key, s.err
}

func TestOwnerUnavailableAndCancellation(t *testing.T) {
	f := authSetup(t)
	req := &v1.OpenOwnerRequest{Header: f.header(), Action: v1.OpenOwnerRequest_ACTION_SETUP}
	c := &control{cfg: Config{Agents: newFakeAgents()}}
	if _, err := c.OpenOwner(f.ctx, req); status.Code(err) != codes.Unimplemented {
		t.Fatal("no owner service", err)
	}
	s := &testOwner{}
	c.cfg.OwnerService = s
	c.draining = true
	if _, err := c.OpenOwner(f.ctx, req); status.Code(err) != status.Code(unavailable) || s.calls != 0 {
		t.Fatal("draining allowed owner", err)
	}
	c.draining = false
	if _, err := c.OpenOwner(f.ctx, req); status.Code(err) != status.Code(unavailable) {
		t.Fatal("accepted zero owner", err)
	}
	for e, code := range map[error]codes.Code{ErrOwnerCancelled: codes.Canceled, ErrOwnerRefused: codes.FailedPrecondition, ErrAgentBusy: codes.ResourceExhausted} {
		s.err = e
		if _, err := c.OpenOwner(f.ctx, req); status.Code(err) != code {
			t.Fatalf("owner %v: %v", e, err)
		}
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.key, s.err = [32]byte(pub), nil
	out, err := c.OpenOwner(f.ctx, req)
	if err != nil || out.RequestId != req.Header.RequestId || [32]byte(out.Owner) != s.key {
		t.Fatal("wrong owner response", err)
	}
}
