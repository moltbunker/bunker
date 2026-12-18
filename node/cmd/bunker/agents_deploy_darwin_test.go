//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/authoring"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/wasmapp"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCloneStartupContext(t *testing.T) {
	maxWait := time.Minute + 2*runtime.StartAllowance(artifacts.MaxSize)
	for _, tt := range []struct {
		name           string
		size           int
		lifetime, want time.Duration
	}{
		{"small", 2 << 20, time.Hour, time.Minute},
		{"large", 2<<20 + 1, time.Hour, 136 * time.Second},
		{"maximum", artifacts.MaxSize, time.Hour, maxWait},
		{"resume", 0, time.Hour, maxWait},
		{"short-release", artifacts.MaxSize, 42 * time.Second, 42 * time.Second},
		{"resume-near-expiry", 0, 5 * time.Second, 5 * time.Second},
		{"expired", 0, 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				ctx, cancel := cloneStartupContext(t.Context(), uint64(start.Add(tt.lifetime).Unix()), tt.size)
				defer cancel()
				<-ctx.Done()
				if got := time.Since(start); got != tt.want || ctx.Err() != context.DeadlineExceeded {
					t.Fatalf("waited %v, want %v, error %v", got, tt.want, ctx.Err())
				}
			})
		})
	}

	parent, stop := context.WithCancel(t.Context())
	ctx, cancel := cloneStartupContext(parent, uint64(time.Now().Add(time.Hour).Unix()), 0)
	defer cancel()
	stop()
	if ctx.Err() != context.Canceled {
		t.Fatal("resume ignored caller cancellation")
	}
}

func noAgentControl(t *testing.T) func() agentControl {
	return func() agentControl { t.Fatal("reached the node"); return agentControl{} }
}

func runDeploy(t *testing.T, args ...string) error {
	t.Helper()
	return runDeployWith(t, noAgentControl(t), args...)
}

func runDeployWith(t *testing.T, control func() agentControl, args ...string) error {
	t.Helper()
	cmd := deployAgentCommand(control, func(*cobra.Command, []*pb.Agent) error { return nil })
	cmd.SetArgs(args)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SilenceUsage, cmd.SilenceErrors = true, true
	return cmd.ExecuteContext(t.Context())
}

// Each tier names memory the node accepts. An unknown tier stops before
// anything is read or signed.
func TestAgentDeployTiers(t *testing.T) {
	want := map[string]uint64{"minimal": 512 << 20, "standard": 1 << 30, "performance": 4 << 30}
	for tier, memory := range want {
		if got := rpc.DeploymentMemory(tier); got != memory {
			t.Errorf("%s: %d bytes", tier, got)
		}
		q := &pb.PrepareAgentRequest{Header: &pb.Header{Major: rpc.Major, Profile: "lab", RequestId: "id"}, Name: "shift",
			BuildDir: "/private/tmp/build", Component: make([]byte, 32), Receipt: make([]byte, 32), Owner: make([]byte, 32),
			Seconds: 60, MemoryBytes: memory}
		q.Component[0], q.Receipt[0], q.Owner[0] = 1, 2, 3
		if err := rpc.CheckRequest(q); err != nil {
			t.Errorf("%s refused by the node: %v", tier, err)
		}
	}
	cmd := deployAgentCommand(noAgentControl(t), nil)
	if f := cmd.Flags().Lookup("tier"); f == nil || f.DefValue != "minimal" {
		t.Fatal("the default tier is not minimal")
	}
	err := runDeploy(t, t.TempDir(), "--name", "shift", "--tier", "huge")
	if err == nil || err.Error() != "choose a tier with --tier: minimal, standard or performance" {
		t.Fatal("unknown tier", err)
	}
}

type reviewBuilder struct {
	api.Builder
	kit authoring.Kit
}

func (b reviewBuilder) Inspect(ctx context.Context, q *pb.InspectBuildRequest) (*pb.BuildReview, error) {
	raw, size, err := b.kit.Inspect(ctx, q.Directory)
	if size > artifacts.MaxSize {
		return nil, status.Error(codes.OutOfRange, strconv.FormatUint(size, 10))
	}
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, "invalid build")
	}
	return &pb.BuildReview{RequestId: q.Header.RequestId, Receipt: raw, ComponentBytes: size}, nil
}

// A program over 64 MiB is refused by size before it is read. One of
// exactly 64 MiB passes the review.
func TestAgentDeployProgramLimit(t *testing.T) {
	dir, err := os.MkdirTemp("/private/tmp", "bk-deploy-")
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("create disposable build folder")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	pin := func(s string) string { return buildHex(sha256.Sum256([]byte(s))) }
	kit := authoring.Kit{ReviewKit: pin("kit"), ReviewImage: pin("image")}
	c := deployControl(t, reviewBuilder{kit: kit})

	write := func(size int64) [32]byte {
		t.Helper()
		path := filepath.Join(dir, "agent.wasm")
		_ = os.Remove(path)
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		// Sparse: only the header is written.
		if _, err := f.Write([]byte("\x00asm\x0d\x00\x01\x00")); err != nil || f.Truncate(size) != nil || f.Close() != nil || os.Chmod(path, 0400) != nil {
			t.Fatal("write program")
		}
		h := sha256.New()
		f, err = os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := io.Copy(h, f); err != nil {
			t.Fatal(err)
		}
		return [32]byte(h.Sum(nil))
	}
	receipt := func(component [32]byte) {
		t.Helper()
		raw, err := json.Marshal(wasmapp.Receipt{Profile: "local-c-v1", Source: pin("source"), Image: kit.ReviewImage, Kit: kit.ReviewKit,
			Route: "shift", Input: pin(""), Expected: pin("abc"), Core: pin("core"), Component: buildHex(component), Builds: 2})
		path := filepath.Join(dir, "receipt.json")
		_ = os.Remove(path)
		if err != nil || os.WriteFile(path, raw, 0400) != nil {
			t.Fatal("write receipt")
		}
	}

	component := write(artifacts.MaxSize)
	receipt(component)
	d, _, err := c.reviewBuild(t.Context(), dir, "")
	if err != nil || d.component != component || d.size != artifacts.MaxSize {
		t.Fatal("refused a 64 MiB program", err)
	}

	receipt(write(artifacts.MaxSize + 1))
	const tooLarge = "that program is 67108865 bytes. The limit is 64 MiB (67108864 bytes)"
	if _, _, err := c.reviewBuild(t.Context(), dir, ""); err == nil || err.Error() != tooLarge {
		t.Fatal("oversize program", err)
	}
	if err := runDeployWith(t, func() agentControl { return c }, dir, "--name", "shift"); err == nil || err.Error() != tooLarge {
		t.Fatal("oversize program through the command", err)
	}
}

type tooLargeAgents struct{ api.AgentHost }

func (tooLargeAgents) Snapshot() ([]*pb.Agent, uint64, <-chan struct{}) { return nil, 1, nil }
func (tooLargeAgents) Prepare(context.Context, *pb.PrepareAgentRequest) (*pb.Agent, []byte, error) {
	return nil, nil, api.ErrAgentTooLarge
}

func deployControl(t *testing.T, builder api.Builder) agentControl {
	t.Helper()
	return deployServices(t, builder, tooLargeAgents{}, nil)
}

func deployServices(t *testing.T, builder api.Builder, agents api.AgentHost, owner api.OwnerService) agentControl {
	t.Helper()
	// A short path keeps the control socket inside the disposable profile.
	dir, err := os.MkdirTemp("/private/tmp", "bk-large-")
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("create disposable profile")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p, err := profile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	db, err := storage.Open(t.Context(), p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	server, err := api.Start(api.Config{Dir: p.Dir(), State: db, Agents: agents, Builder: builder, OwnerService: owner})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	})
	return agentControl{p.Dir()}
}

// The node's refusal of an agent that no clone could hold reaches the
// owner as advice to pick a smaller tier or program.
func TestAgentTooLargeMessage(t *testing.T) {
	c := deployControl(t, nil)
	d := agentDeployment{name: "shift", build: "/private/tmp/build", request: "request-one", seconds: 60, memory: 4 << 30}
	d.component[0], d.receipt[0], d.owner[0] = 1, 2, 3
	if _, err := c.prepare(t.Context(), d); !errors.Is(err, errAgentLarge) {
		t.Fatal("too large agent", err)
	}
}
