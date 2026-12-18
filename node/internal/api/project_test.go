package api

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCreateProjectAccessAndResponse(t *testing.T) {
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	const method = v1.Control_CreateProject_FullMethodName
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		q := &v1.CreateProjectRequest{Header: f.header(), Parent: "/work", Name: "starter", Language: "c"}
		f.sign(t, role, method, q)
		if _, err := f.server.authorize(f.ctx, method, q); (err == nil) != (role == "cli") {
			t.Errorf("%s access: %v", role, err)
		}
		if _, ok := agentAccess(method, role, &v1.StatusRequest{}); ok {
			t.Error("wrong message type")
		}
		if checkProjectReply(q, &v1.CreateProjectReply{Directory: "/work/starter", Source: "agent.c"}) != nil {
			t.Fatal("valid response rejected")
		}
		for _, reply := range []*v1.CreateProjectReply{nil, {Directory: "/work/other", Source: "agent.c"}, {Directory: "/work/starter", Source: "agent.rs"}, {Directory: "/work/starter", Source: "../agent.c"}} {
			if checkProjectReply(q, reply) == nil {
				t.Error("unbound project reply")
			}
		}
	}
}

func TestCreateProjectSafety(t *testing.T) {
	f := authSetup(t)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(root, "state")
	if err := os.Mkdir(profile, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(t.Context(), profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	c := &control{auth: f.server, cfg: Config{Dir: profile, State: db}, commits: make(chan struct{}, 1)}
	ctx := context.WithValue(context.WithValue(f.ctx, roleKey{}, "cli"), callerKey{}, "test-cli")
	q := &v1.CreateProjectRequest{Header: f.header(), Parent: root, Name: "demo", Language: "python"}
	refuse := func(ctx context.Context, want codes.Code) {
		t.Helper()
		if got, err := c.CreateProject(ctx, q); got != nil || status.Code(err) != want {
			t.Fatalf("expected %v, got %v, %v", want, got, err)
		}
	}
	refuse(ctx, codes.Unimplemented)
	c.cfg.Agents = newFakeAgents()
	refuse(f.ctx, codes.Unauthenticated)
	refuse(context.WithValue(ctx, roleKey{}, "desktop"), codes.Unauthenticated)
	c.draining = true
	refuse(ctx, codes.FailedPrecondition)
	c.draining = false
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(cancelled, codes.Canceled)
	linked := filepath.Join(root, "linked")
	if err := os.Symlink(root, linked); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{linked, filepath.Join(linked, "new"), profile, filepath.Join(profile, "new")} {
		q.Parent = path
		refuse(ctx, codes.InvalidArgument)
	}
	for _, path := range []string{"new", "demo", "state/new", "state/demo"} {
		if _, err := os.Lstat(filepath.Join(root, path)); !os.IsNotExist(err) {
			t.Fatalf("refusal wrote %s", path)
		}
	}
	q.Parent = root
	q.Name = "linked"
	refuse(ctx, codes.AlreadyExists)
	q.Name = "demo"
	// Overlapping calls with the same ID must return the original success.
	results := make(chan error, 4)
	for range cap(results) {
		go func() {
			r, err := c.CreateProject(ctx, q)
			if err == nil {
				err = checkProjectReply(q, r)
			}
			results <- err
		}()
	}
	for range cap(results) {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	q.Language = "go"
	refuse(ctx, codes.Aborted)
	q.Language = "python"
	refuse(context.WithValue(ctx, callerKey{}, "other"), codes.AlreadyExists)
	if err := os.Rename(filepath.Join(root, q.Name), filepath.Join(root, "moved")); err != nil {
		t.Fatal(err)
	}
	refuse(ctx, codes.Aborted)
	if _, err := os.Lstat(filepath.Join(root, q.Name)); !os.IsNotExist(err) {
		t.Error("retry recreated a moved project")
	}
}

func TestCreateProjectCanonical(t *testing.T) {
	f := authSetup(t)
	q := &v1.CreateProjectRequest{Header: f.header(), Parent: "/work", Name: "demo", Language: "rust"}
	for _, path := range []string{"", "/", "relative", "/work/", "/work/../x", "/work//x", "/work\n", "/work\x00"} {
		q.Parent = path
		if rpc.CheckRequest(q) == nil {
			t.Error("accepted invalid parent", path)
		}
	}
	q.Parent = "/work"
	q.Language = "../agent.c"
	if rpc.CheckRequest(q) == nil {
		t.Error("accepted invalid language")
	}
	q.Language = "rust"
	q.Name = "../demo"
	if rpc.CheckRequest(q) == nil {
		t.Error("accepted invalid name")
	}
	q.Name = "demo"
	q.Header.Proof = []byte{1}
	if rpc.CheckRequest(q) == nil {
		t.Error("accepted malformed proof")
	}
}
