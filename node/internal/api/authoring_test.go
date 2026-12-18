package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAuthoringAccess(t *testing.T) {
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	source := []byte("hello")
	pin := sha256.Sum256(source)
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		for _, call := range []agentCall{
			{v1.Control_BuildProject_FullMethodName, &v1.BuildProjectRequest{Header: f.header(), Directory: "/work/project"}, false},
			{v1.Control_BuildAgent_FullMethodName, &v1.BuildAgentRequest{Header: f.header(), Directory: "/work/build", Language: "c", Route: "test", Source: source, SourceSha256: pin[:], ExpectedSha256: pin[:]}, false},
			{v1.Control_InspectBuild_FullMethodName, &v1.InspectBuildRequest{Header: f.header(), Directory: "/work/build"}, false},
			{v1.Control_TestBuild_FullMethodName, &v1.TestBuildRequest{Header: f.header(), Component: "/work/build/agent.wasm", Route: "test", ComponentSha256: pin[:]}, false},
		} {
			f.sign(t, role, call.method, call.msg)
			_, err := f.server.authorize(f.ctx, call.method, call.msg)
			if role == "desktop" {
				if status.Code(err) != codes.PermissionDenied {
					t.Fatalf("read-only access to %s: %v", call.method, err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s denied %s: %v", role, call.method, err)
			}
			if _, err = f.server.authorize(f.ctx, call.method, call.msg); status.Code(err) != codes.Unauthenticated {
				t.Fatal("replayed build proof accepted")
			}
		}
	}
}

func TestAuthoringDeadlineAndReplay(t *testing.T) {
	f := authSetup(t)
	c := &control{auth: f.server}
	q := &v1.BuildProjectRequest{Header: f.header(), Directory: "/work/project"}
	const method = v1.Control_BuildProject_FullMethodName
	info := &grpc.UnaryServerInfo{FullMethod: method}
	f.sign(t, "cli", method, q)
	called := 0
	run := func(ctx context.Context, _ any) (any, error) {
		called++
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) <= challengeTTL || time.Until(deadline) > 175*time.Second {
			t.Fatal("unexpected build deadline")
		}
		return nil, nil
	}
	if _, err := c.unary(f.ctx, q, info, run); err != nil {
		t.Fatal(err)
	}
	if _, err := c.unary(f.ctx, q, info, run); status.Code(err) != codes.Unauthenticated || called != 1 {
		t.Fatal("proof outlived its use")
	}
	q.Header = f.header()
	f.sign(t, "cli", method, q)
	f.clock.Advance(2 * challengeTTL)
	if _, err := c.unary(f.ctx, q, info, run); status.Code(err) != codes.Unauthenticated || called != 1 {
		t.Fatal("build deadline extended admission")
	}
}

func TestAuthoringBindings(t *testing.T) {
	f := authSetup(t)
	q := &v1.BuildProjectRequest{Header: f.header(), Directory: "/work/app"}
	for _, dir := range []string{q.Directory, "/work/app/.bunker/build-0123456789ab"} {
		if checkProjectBuildReply(q, &v1.ProjectBuildReply{RequestId: q.Header.RequestId, Directory: dir}) != nil {
			t.Fatal(dir)
		}
	}
	for _, r := range []*v1.ProjectBuildReply{nil, {RequestId: "wrong", Directory: q.Directory}, {RequestId: q.Header.RequestId, Directory: "/other"}, {RequestId: q.Header.RequestId, Directory: "/work/app/.bunker/wrong"}, {RequestId: q.Header.RequestId, Directory: q.Directory, Input: "different"}} {
		if checkProjectBuildReply(q, r) == nil {
			t.Fatal("accepted mismatched project")
		}
	}
	src := bytes.Repeat([]byte("x"), 64<<10)
	sum := sha256.Sum256(src)
	req := &v1.BuildAgentRequest{Header: f.header(), Directory: "/work/app", Language: "c", Source: src, SourceSha256: sum[:], Route: "test", Input: make([]byte, 256<<10), ExpectedSha256: agentPin(7)}
	if err := rpc.CheckRequest(req); err != nil {
		t.Fatal(err)
	}
	req.SaveSource = true
	if rpc.CheckRequest(req) == nil {
		t.Fatal("oversized authoring probe")
	}
	req.Input = nil
	req.Source[0] = 'y'
	if rpc.CheckRequest(req) == nil {
		t.Fatal("unbound source")
	}
	req.Source[0] = 'x'
	req.Directory = "/work/../bad"
	if rpc.CheckRequest(req) == nil {
		t.Fatal("unclean destination")
	}
	c := &control{cfg: Config{Agents: newFakeAgents()}}
	if _, err := c.builder(); status.Code(err) != codes.Unimplemented {
		t.Fatal("missing toolchain accepted")
	}
	c.draining = true
	if _, err := c.builder(); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("admitted build while draining")
	}
}
