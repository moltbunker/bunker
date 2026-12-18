package api

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// GitHubProjects runs manual and scheduled checks through the same bounded
// queue. It is installed only with an agent host and the offline builder.
type GitHubProjects interface {
	BuildGitHub(context.Context, *v1.BuildGitHubRequest) (*v1.GitHubProjectReply, error)
	CheckFollows(context.Context) (*v1.FollowReport, error)
}

func (c *control) github(ctx context.Context, req rpc.ControlRequest) (GitHubProjects, error) {
	if ctx.Value(roleKey{}) != "cli" || rpc.CheckRequest(req) != nil || req.GetHeader().Profile != c.auth.profile {
		return nil, denied
	}
	if _, err := c.agents(true); err != nil {
		return nil, err
	}
	if c.cfg.GitHub == nil {
		return nil, status.Error(codes.Unimplemented, "repository builds unavailable")
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	return c.cfg.GitHub, nil
}

func (c *control) BuildGitHub(ctx context.Context, q *v1.BuildGitHubRequest) (*v1.GitHubProjectReply, error) {
	g, err := c.github(ctx, q)
	if err != nil {
		return nil, err
	}
	r, err := g.BuildGitHub(ctx, q)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, denied
	}
	r.RequestId = q.Header.RequestId
	if checkGitHubReply(q, r, c.cfg.Dir) != nil {
		return nil, denied
	}
	return r, nil
}

func (c *control) CheckFollows(ctx context.Context, q *v1.CheckFollowsRequest) (*v1.FollowReport, error) {
	g, err := c.github(ctx, q)
	if err != nil {
		return nil, err
	}
	r, err := g.CheckFollows(ctx)
	if err != nil {
		return nil, err
	}
	if r == nil {
		return nil, denied
	}
	r.RequestId = q.Header.RequestId
	if checkGitHubReply(q, r, c.cfg.Dir) != nil {
		return nil, denied
	}
	return r, nil
}

var projectBuildName = regexp.MustCompile("^build-[a-f0-9]{12}$")

func checkGitHubReply(req rpc.ControlRequest, reply any, profile string) error {
	switch q := req.(type) {
	case *v1.BuildGitHubRequest:
		r, _ := reply.(*v1.GitHubProjectReply)
		if q == nil || rpc.CheckGitHubReply(r) != nil || r.RequestId != q.GetHeader().GetRequestId() {
			return denied
		}
		l, err := rpc.ParseGitHubLink(q.Link)
		_, rev, _ := strings.Cut(r.Source, "@")
		commit, _, _ := strings.Cut(rev, "/")
		expected := filepath.Join(profile, "sources", "github.com", l.Owner, l.Repo, commit, l.Folder, ".bunker")
		if err != nil || filepath.Dir(r.Project.Directory) != expected || !projectBuildName.MatchString(filepath.Base(r.Project.Directory)) ||
			l.Source(commit) != r.Source || rpc.GitHubCommit(l.Ref) && commit != l.Ref || r.Branch != l.Branch(q.Follow) {
			return denied
		}
	case *v1.CheckFollowsRequest:
		r, _ := reply.(*v1.FollowReport)
		if q == nil || rpc.CheckGitHubReply(r) != nil || r.RequestId != q.GetHeader().GetRequestId() {
			return denied
		}
	default:
		return denied
	}
	return nil
}
