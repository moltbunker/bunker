package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
	"bunker.local/node/internal/wasmapp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type blockedBuild struct {
	Builder
	calls  atomic.Int32
	begin  chan struct{}
	finish chan struct{}
	raw    []byte
}

func (b *blockedBuild) Build(ctx context.Context, q *v1.BuildAgentRequest) (*v1.BuildAgentReply, error) {
	if b.calls.Add(1) == 1 {
		close(b.begin)
	}
	select {
	case <-b.finish:
		return &v1.BuildAgentReply{RequestId: q.Header.RequestId, Receipt: b.raw, Reply: []byte("OK")}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (b *blockedBuild) Project(ctx context.Context, dir string) (*v1.ProjectBuildReply, error) {
	return &v1.ProjectBuildReply{Directory: filepath.Join(dir, ".bunker", "build-123456abcdef"), Name: "example"}, ctx.Err()
}

func (b *blockedBuild) Inspect(ctx context.Context, q *v1.InspectBuildRequest) (*v1.BuildReview, error) {
	return &v1.BuildReview{RequestId: q.Header.RequestId, Receipt: b.raw, ComponentBytes: 2048}, ctx.Err()
}

func TestBuildOperationHandoff(t *testing.T) {
	for _, interrupt := range []bool{false, true} {
		name := "complete"
		if interrupt {
			name = "interrupt"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			dir := privateEndpoint(t).dir
			source := []byte("public fixture source for the isolated build")
			sum, expected, empty := sha256.Sum256(source), sha256.Sum256([]byte("OK")), sha256.Sum256(nil)
			pin := hex.EncodeToString(agentPin(7))
			receipt := wasmapp.Receipt{Profile: "local-c-v1", Source: hex.EncodeToString(sum[:]), Kit: pin, Image: pin, Core: pin, Route: "run",
				Input: hex.EncodeToString(empty[:]), Expected: hex.EncodeToString(expected[:]), Component: pin, Builds: 2}
			raw, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			b := &blockedBuild{begin: make(chan struct{}), finish: make(chan struct{}), raw: raw}
			peer := testkit.NewSigner(t).Public
			start := func() func() {
				t.Helper()
				db, err := storage.Open(ctx, dir)
				if err != nil {
					t.Fatal(err)
				}
				if err = db.BindPeer(ctx, peer); err != nil {
					t.Fatal(err)
				}
				server, err := Start(Config{State: db, Dir: dir, Agents: newFakeAgents(), Builder: b, DesktopLifecycle: true})
				if err != nil {
					t.Fatal(err)
				}
				stopped := false
				stop := func() {
					if !stopped {
						stopped = true
						if err := server.Shutdown(ctx); err != nil {
							t.Error(err)
						}
						if err := db.Close(); err != nil {
							t.Error(err)
						}
					}
				}
				t.Cleanup(stop)
				return stop
			}
			connect := func(role string) *Client {
				t.Helper()
				c, err := Dial(ctx, dir, role)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			stop := start()
			cli, ui := connect("cli"), connect("lifecycle")
			request := func(c *Client, id string) *v1.BuildAgentRequest {
				return &v1.BuildAgentRequest{Header: c.Header(id), Directory: "/work/build", Language: "c", Route: "run", Source: source, SourceSha256: sum[:], ExpectedSha256: expected[:]}
			}
			check := func(c *Client, state string) {
				t.Helper()
				r, err := c.GetBuildStatus(ctx, &v1.BuildStatusRequest{Header: c.Header(""), Directory: "/work/build"})
				if err != nil || r.State != state || r.OperationId != "example" || r.Kind != "source" || (state == "built") != (len(r.Receipt) > 0) {
					t.Fatalf("expected %s, got %s: %v", state, r.GetState(), err)
				}
			}
			reader := connect("desktop")
			if _, err := reader.GetBuildStatus(ctx, &v1.BuildStatusRequest{Header: reader.Header(""), OperationId: "example"}); status.Code(err) != codes.PermissionDenied {
				t.Fatalf("read-only role: %v", err)
			}
			lost, disconnect := context.WithCancel(ctx)
			defer disconnect()
			response := make(chan error, 1)
			go func() { _, err := cli.BuildAgent(lost, request(cli, "example")); response <- err }()
			select {
			case <-b.begin:
			case err := <-response:
				t.Fatal(err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			disconnect()
			if err := <-response; err == nil {
				t.Fatal("request did not detach")
			}
			cli.Close()
			check(ui, "running")
			snapshot, err := reader.GetStatus(ctx, &v1.StatusRequest{Header: reader.Header("")})
			if err != nil || snapshot.ActiveJobs != 1 {
				t.Fatalf("missing active build: %v", err)
			}
			changed := request(ui, "example")
			changed.Route = "another"
			if _, err := ui.BuildAgent(ctx, changed); status.Code(err) != codes.AlreadyExists {
				t.Fatalf("changed body: %v", err)
			}
			if _, err := ui.BuildAgent(ctx, request(ui, "other")); status.Code(err) != codes.ResourceExhausted {
				t.Fatalf("duplicate target: %v", err)
			}
			if !interrupt {
				close(b.finish)
				if _, err := ui.BuildAgent(ctx, request(ui, "example")); err != nil {
					t.Fatal(err)
				}
				check(ui, "built")
				if _, err := ui.BuildProject(ctx, &v1.BuildProjectRequest{Header: ui.Header("project"), Directory: "/work/project"}); err != nil {
					t.Fatal(err)
				}
			}
			stop()
			index, err := os.ReadFile(filepath.Join(dir, "build-operations.v1"))
			if err != nil || bytes.Contains(index, source) {
				t.Fatal("invalid index", err)
			}
			restart := start()
			defer restart()
			other := connect("cli")
			if interrupt {
				check(other, "interrupted")
				if _, err := other.BuildAgent(ctx, request(other, "example")); status.Code(err) != codes.FailedPrecondition {
					t.Fatalf("interrupted retry: %v", err)
				}
			} else {
				check(other, "built")
				if _, err := other.BuildAgent(ctx, request(other, "example")); err != nil {
					t.Fatal(err)
				}
				receipt.Component = hex.EncodeToString(agentPin(8))
				b.raw, err = json.Marshal(receipt)
				if err != nil {
					t.Fatal(err)
				}
				check(other, "changed")
				r, err := other.GetBuildStatus(ctx, &v1.BuildStatusRequest{Header: other.Header(""), OperationId: "project"})
				if err != nil || r.GetState() != "changed" {
					t.Fatalf("project receipt replacement: %v", err)
				}
			}
			if b.calls.Load() != 1 {
				t.Fatal("a second job ran")
			}
		})
	}
}
