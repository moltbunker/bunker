package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// The CLI and the explicitly enrolled desktop lifecycle role share the
// local owner's build history. A harness has its own actor-scoped journal.
type buildEntry struct {
	ID, Directory, Kind, State string
	Boot                       uint64
	Input                      [32]byte
	Result, Receipt            [32]byte
	Size                       int
}

type buildOperations struct {
	mu      sync.Mutex
	jobs    sync.WaitGroup
	active  map[string]chan struct{}
	entries []buildEntry
}

const (
	maxBuildEntries = 4096
	maxBuildHistory = 64 << 20
)

func (c *control) loadBuilds() error {
	b := &c.builds
	if b.active != nil {
		return nil
	}
	data, err := c.cfg.State.BuildIndex()
	if err != nil {
		return unavailable
	}
	var entries []buildEntry
	if len(data) > 0 {
		if json.Unmarshal(data, &entries) != nil || len(entries) == 0 || len(entries) > maxBuildEntries {
			return unavailable
		}
		ids := map[string]bool{}
		for i := range entries {
			e := &entries[i]
			if e.ID == "" || e.Directory == "" || (e.Kind != "project" && e.Kind != "source" && e.Kind != "repository") || ids[e.ID] || e.Boot == 0 || e.Boot > c.auth.generation || e.Size < 0 || e.Size > 270<<10 || e.Input == [32]byte{} {
				return unavailable
			}
			switch e.State {
			case "running", "failed", "interrupted":
				if e.Size != 0 || e.Result != [32]byte{} || e.Receipt != [32]byte{} {
					return unavailable
				}
			case "built":
				if e.Size == 0 || e.Result == [32]byte{} || e.Receipt == [32]byte{} {
					return unavailable
				}
			default:
				return unavailable
			}
			ids[e.ID] = true
			if e.State == "running" {
				e.State = "interrupted"
			}
		}
	}
	b.entries = entries
	b.active = make(map[string]chan struct{})
	return nil
}

func (c *control) saveBuilds() error {
	raw, err := json.Marshal(c.builds.entries)
	if err != nil || c.cfg.State.SaveBuildIndex(raw) != nil {
		return unavailable
	}
	return nil
}

func buildIdentity(req rpc.ControlRequest) (string, string, [32]byte, error) {
	normalized := proto.Clone(req).(rpc.ControlRequest)
	h := normalized.GetHeader()
	h.Proof, h.Nonce = nil, nil
	raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(normalized)
	if err != nil {
		return "", "", [32]byte{}, invalid
	}
	switch q := normalized.(type) {
	case *v1.BuildAgentRequest:
		return "source", q.Directory, sha256.Sum256(append([]byte("BuildAgent\x00"), raw...)), nil
	case *v1.BuildGitHubRequest:
		return "repository", q.Link, sha256.Sum256(append([]byte("BuildGitHub\x00"), raw...)), nil
	case *v1.BuildProjectRequest:
		return "project", q.Directory, sha256.Sum256(append([]byte("BuildProject\x00"), raw...)), nil
	}
	return "", "", [32]byte{}, invalid
}

func (c *control) recordedBuild(e buildEntry) (proto.Message, error) {
	if e.State != "built" {
		return nil, status.Error(codes.FailedPrecondition, "build did not finish, use a new request")
	}
	data, err := c.cfg.State.BuildResult(e.Result)
	if err != nil || len(data) != e.Size {
		return nil, unavailable
	}
	if e.Kind == "source" {
		r := &v1.BuildAgentReply{}
		if rpc.DecodeControl(data, r) != nil || r.RequestId != e.ID {
			return nil, unavailable
		}
		return r, nil
	}
	if e.Kind == "repository" {
		r := &v1.GitHubProjectReply{}
		if rpc.DecodeControl(data, r) != nil || checkGitHubReply(&v1.BuildGitHubRequest{Header: &v1.Header{RequestId: e.ID}, Link: e.Directory, Follow: r.Branch != ""}, r, c.cfg.Dir) != nil {
			return nil, unavailable
		}
		return r, nil
	}
	r := &v1.ProjectBuildReply{}
	if rpc.DecodeControl(data, r) != nil || checkProjectBuildReply(&v1.BuildProjectRequest{Header: &v1.Header{RequestId: e.ID}, Directory: e.Directory}, r) != nil {
		return nil, unavailable
	}
	return r, nil
}

func buildOutput(dir string, msg any) string {
	switch r := msg.(type) {
	case *v1.ProjectBuildReply:
		return r.Directory
	case *v1.GitHubProjectReply:
		return r.Project.Directory
	}
	return dir
}

func (c *control) finishBuild(ctx context.Context, header *v1.Header, index int, reply any, callErr error) error {
	var pin [32]byte
	if callErr == nil {
		switch r := reply.(type) {
		case *v1.BuildAgentReply:
			pin = sha256.Sum256(r.Receipt)
		case *v1.ProjectBuildReply, *v1.GitHubProjectReply:
			review, err := c.InspectBuild(ctx, &v1.InspectBuildRequest{Header: header, Directory: buildOutput("", r)})
			if err != nil {
				callErr = err
			} else {
				pin = sha256.Sum256(review.Receipt)
			}
		default:
			callErr = unavailable
		}
	}
	if callErr != nil && ctx.Err() != nil {
		callErr = ctx.Err()
	}
	b := &c.builds
	b.mu.Lock()
	defer b.mu.Unlock()
	e := &b.entries[index]
	defer delete(b.active, e.ID)
	defer close(b.active[e.ID])
	e.State = "failed"
	if errors.Is(callErr, context.Canceled) || status.Code(callErr) == codes.Canceled {
		e.State = "interrupted"
	}
	if callErr == nil {
		m, ok := reply.(proto.Message)
		if !ok {
			return unavailable
		}
		raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(m)
		if err != nil {
			return unavailable
		}
		digest, err := c.cfg.State.SaveBuildResult(raw)
		if err != nil {
			return unavailable
		}
		e.Result, e.Size, e.State, e.Receipt = digest, len(raw), "built", pin
	}
	if c.saveBuilds() != nil {
		e.State, e.Result, e.Size, e.Receipt = "interrupted", [32]byte{}, 0, [32]byte{}
		return unavailable
	}
	return callErr
}

// This runs after authorization and before the first write. Closing either
// client only detaches its waiter. Stopping the daemon cancels the VM and
// an interrupted operation never receives another pair of attempts.
func (c *control) runBuild(ctx context.Context, method string, req rpc.ControlRequest, handler grpc.UnaryHandler) (any, error) {
	if _, err := c.builder(); err != nil {
		return nil, err
	}
	kind, dir, pin, err := buildIdentity(req)
	if err != nil {
		return nil, err
	}
	id := req.GetHeader().RequestId
	b := &c.builds
	b.mu.Lock()
	if err := c.loadBuilds(); err != nil {
		b.mu.Unlock()
		return nil, err
	}
	var used int
	for i := len(b.entries) - 1; i >= 0; i-- {
		e := b.entries[i]
		used += e.Size
		if e.ID == id {
			wait := b.active[id]
			b.mu.Unlock()
			if e.Input != pin {
				return nil, status.Error(codes.AlreadyExists, "build request changed")
			}
			if wait != nil {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-wait:
				}
				b.mu.Lock()
				e = b.entries[i]
				b.mu.Unlock()
			}
			cached, err := c.recordedBuild(e)
			if err != nil {
				return nil, err
			}
			review, err := c.InspectBuild(ctx, &v1.InspectBuildRequest{Header: req.GetHeader(), Directory: buildOutput(e.Directory, cached)})
			if err != nil || sha256.Sum256(review.Receipt) != e.Receipt {
				return nil, status.Error(codes.FailedPrecondition, "build output changed")
			}
			return cached, nil
		}
		if e.Directory == dir && e.State == "running" {
			b.mu.Unlock()
			return nil, full
		}
	}
	if len(b.entries) >= maxBuildEntries || used+(len(b.active)+1)*(270<<10) > maxBuildHistory {
		b.mu.Unlock()
		return nil, full
	}
	if ctx.Err() != nil {
		b.mu.Unlock()
		return nil, ctx.Err()
	}
	// Publish admission under the same lock as Drain and lifecycle Stop.
	c.mu.Lock()
	if c.draining {
		c.mu.Unlock()
		b.mu.Unlock()
		return nil, unavailable
	}
	c.buildJobs++
	c.notifyLocked()
	c.mu.Unlock()
	finished := func() {
		c.mu.Lock()
		c.buildJobs--
		c.notifyLocked()
		c.mu.Unlock()
	}
	index := len(b.entries)
	b.entries = append(b.entries, buildEntry{ID: id, Directory: dir, Kind: kind, Input: pin, Boot: c.auth.generation, State: "running"})
	if err := c.saveBuilds(); err != nil {
		finished()
		b.entries = b.entries[:index]
		b.mu.Unlock()
		return nil, err
	}
	b.active[id] = make(chan struct{})
	b.jobs.Add(1)
	b.mu.Unlock()
	type outcome struct {
		result any
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		defer b.jobs.Done()
		defer finished()
		job, cancel := context.WithTimeout(context.WithoutCancel(ctx), unaryTimeout(method, 175*time.Second))
		defer cancel()
		go func() {
			select {
			case <-c.halt:
				cancel()
			case <-job.Done():
			}
		}()
		r, err := handler(job, req)
		if err = c.finishBuild(job, req.GetHeader(), index, r, err); err != nil {
			r = nil
		}
		done <- outcome{r, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case out := <-done:
		return out.result, out.err
	}
}

func (c *control) GetBuildStatus(ctx context.Context, q *v1.BuildStatusRequest) (*v1.BuildStatus, error) {
	role := ctx.Value(roleKey{})
	if role != "cli" && role != "lifecycle" || rpc.CheckRequest(q) != nil || q.Header.Profile != c.auth.profile {
		return nil, denied
	}
	if c.cfg.State == nil || c.cfg.Builder == nil || c.cfg.Agents == nil {
		return nil, status.Error(codes.Unimplemented, "build kit unavailable")
	}
	b := &c.builds
	b.mu.Lock()
	if err := c.loadBuilds(); err != nil {
		b.mu.Unlock()
		return nil, err
	}
	var e buildEntry
	for i := len(b.entries) - 1; i >= 0; i-- {
		candidate := b.entries[i]
		if q.OperationId != "" && candidate.ID == q.OperationId || q.Directory != "" && candidate.Directory == q.Directory {
			e = candidate
			break
		}
	}
	b.mu.Unlock()
	if e.ID == "" {
		return nil, status.Error(codes.NotFound, "unknown build operation")
	}
	r := &v1.BuildStatus{RequestId: q.Header.RequestId, Generation: c.auth.generation, OperationId: e.ID, Directory: e.Directory, Kind: e.Kind, State: e.State}
	if e.Kind == "repository" {
		r.Directory = ""
	}
	if e.State == "built" {
		msg, err := c.recordedBuild(e)
		if err != nil {
			return nil, err
		}
		output := buildOutput(e.Directory, msg)
		inspected, err := c.InspectBuild(ctx, &v1.InspectBuildRequest{Header: q.Header, Directory: output})
		if err != nil || inspected == nil || sha256.Sum256(inspected.Receipt) != e.Receipt {
			r.State = "changed"
		} else {
			if e.Kind == "repository" {
				r.Directory = filepath.Dir(filepath.Dir(output))
			}
			r.Output, r.Receipt, r.ComponentBytes = output, inspected.Receipt, inspected.ComponentBytes
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkBuildStatus(q, r, c.auth.generation); err != nil {
		return nil, err
	}
	return r, nil
}
func checkBuildStatus(q *v1.BuildStatusRequest, r *v1.BuildStatus, boot uint64) error {
	if rpc.CheckBuildStatus(r) != nil || r.RequestId != q.Header.RequestId || r.Generation != boot ||
		q.OperationId != "" && q.OperationId != r.OperationId || q.Directory != "" && q.Directory != r.Directory {
		return denied
	}
	return nil
}
