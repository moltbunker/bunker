//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The timer and manual checks share one cache, one build kit, and a single
// slot. Neither entry point can activate an agent or approve a release.
type repositoryService struct {
	root   string
	host   api.AgentHost
	build  func(context.Context, string) (*v1.ProjectBuildReply, error)
	accept func([]byte) (string, error)
	busy   sync.Mutex
	next   int
}

func installGitHub(cfg *api.Config) {
	h, ok := cfg.Agents.(*agentHost)
	b, ready := cfg.Builder.(*macBuilder)
	if !ok || !ready {
		return
	}
	s := &repositoryService{root: filepath.Join(cfg.Dir, "sources"), host: h, build: b.buildProject, accept: b.acceptProject}
	cfg.GitHub = s
	h.look = func(ctx context.Context) {
		if _, err := s.CheckFollows(ctx); err != nil && ctx.Err() == nil {
			h.log.Warn("new versions not checked", "reason", "check_failed")
		}
	}
	h.runs.Go(func() { h.followLoop(followFirst, followEvery) })
}

func (s *repositoryService) BuildGitHub(ctx context.Context, q *v1.BuildGitHubRequest) (*v1.GitHubProjectReply, error) {
	if rpc.CheckGitHubRequest(q) != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid repository link")
	}
	if !s.busy.TryLock() {
		return nil, status.Error(codes.ResourceExhausted, "repository check busy")
	}
	defer s.busy.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 235*time.Second)
	defer cancel()
	link, _ := rpc.ParseGitHubLink(q.Link)
	fetched, err := fetchGitHub(ctx, link, s.root, s.accept)
	if err != nil {
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		var retry notNow
		if errors.As(err, &retry) {
			return nil, status.Error(codes.Unavailable, "repository unavailable")
		}
		return nil, status.Error(codes.InvalidArgument, "project unavailable")
	}
	project, err := s.build(ctx, fetched.dir)
	if err != nil {
		return nil, err
	}
	if project.Name == "" {
		fallback := strings.ToLower(link.Repo)
		if rpc.ValidAgentName(fallback) {
			project.Name = fallback
		}
	}
	return &v1.GitHubProjectReply{Project: project, Source: fetched.name(), Branch: link.Branch(q.Follow)}, nil
}

func (s *repositoryService) CheckFollows(ctx context.Context) (*v1.FollowReport, error) {
	if !s.busy.TryLock() {
		return nil, status.Error(codes.ResourceExhausted, "repository check busy")
	}
	defer s.busy.Unlock()
	// Leave time to return a partial report on the caller's connection.
	// Resume with the first deferred agent on the next pass.
	sweep, cancel := context.WithTimeout(ctx, 225*time.Second)
	defer cancel()
	agents, _, _ := s.host.Snapshot()
	if len(agents) > rpc.MaxAgents {
		return nil, status.Error(codes.ResourceExhausted, "too many agents")
	}
	following := make([]*v1.Agent, 0, len(agents))
	for _, a := range agents {
		if a.Follow != "" && a.State != v1.Agent_STATE_EXPIRED {
			following = append(following, a)
		}
	}
	report := &v1.FollowReport{Results: make([]*v1.FollowResult, len(following))}
	for i := range following {
		at := (s.next + i) % len(following)
		a := following[at]
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		if sweep.Err() != nil {
			report.Results[at] = &v1.FollowResult{Name: a.Name, Result: "later", Reason: rpc.FollowRetry}
			continue
		}
		report.Results[at] = s.checkVersion(sweep, a)
		if sweep.Err() != nil {
			s.next = (at + 1) % len(following)
			for j, other := range following {
				if report.Results[j] == nil {
					report.Results[j] = &v1.FollowResult{Name: other.Name, Result: "later", Reason: rpc.FollowRetry}
				}
			}
			break
		}
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	return report, nil
}

// A checked commit is built once. A transient failure leaves the note
// untouched, so the next check retries. The host checks both the release
// and branch again before storing a note.
func (s *repositoryService) checkVersion(ctx context.Context, a *v1.Agent) *v1.FollowResult {
	r := &v1.FollowResult{Name: a.Name, Result: "later", Reason: rpc.FollowRetry}
	if !rpc.ValidAgentFollow(a.Source, a.Follow, a.Update, a.UpdateBuilt) || a.Follow == "" || len(a.Id) != 32 || len(a.Release) != 32 {
		return r
	}
	repo, rest, _ := strings.Cut(a.Source, "@")
	live, folder, _ := strings.Cut(rest, "/")
	link, err := rpc.ParseGitHubLink(repo)
	if err != nil {
		return r
	}
	link.Ref, link.Folder = a.Follow, folder
	newest, err := resolveGitHub(ctx, link)
	if err != nil {
		return r
	}
	if newest == live {
		r.Result, r.Reason = "current", ""
		return r
	}
	link.Ref = newest
	r.Update = link.Source(newest)
	built := a.UpdateBuilt
	if r.Update != a.Update {
		fetched, err := fetchGitHub(ctx, link, s.root, s.accept)
		if err == nil {
			var project *v1.ProjectBuildReply
			project, err = s.build(ctx, fetched.dir)
			if err == nil && rpc.CheckProjectBuildReply(project) != nil {
				return r
			}
		}
		var retry notNow
		if ctx.Err() != nil || errors.As(err, &retry) {
			return r
		}
		switch status.Code(err) {
		case codes.Unavailable, codes.ResourceExhausted, codes.DeadlineExceeded, codes.Canceled, codes.Internal:
			return r
		}
		built = err == nil
		if _, err := s.host.Follow(ctx, [32]byte(a.Id), [32]byte(a.Release), a.Follow, r.Update, built); err != nil {
			return r
		}
	}
	if built {
		r.Result, r.Reason = "built", ""
	} else {
		r.Result, r.Reason = "not_built", rpc.FollowFailed
	}
	return r
}
