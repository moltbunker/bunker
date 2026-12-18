package api

import (
	"context"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

func TestGitHubAccess(t *testing.T) {
	f := authSetup(t)
	var key secret
	rand.Read(key[:])
	f.server.keys["lifecycle"] = key
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		for method, q := range map[string]rpc.ControlRequest{
			v1.Control_BuildGitHub_FullMethodName:  &v1.BuildGitHubRequest{Header: f.header(), Link: "https://github.com/acme/demo"},
			v1.Control_CheckFollows_FullMethodName: &v1.CheckFollowsRequest{Header: f.header()},
		} {
			f.sign(t, role, method, q)
			if _, err := f.server.authorize(f.ctx, method, q); (err == nil) != (role == "cli") {
				t.Errorf("%s %s access %v", role, method, err)
			}
		}
		q := &v1.ChangeAgentRequest{Header: f.header(), Agent: agentPin(1), Release: agentPin(2), Change: v1.ChangeAgentRequest_CHANGE_VERSION, Follow: "main", Update: "github.com/acme/demo@" + strings.Repeat("a", 40), Built: true}
		f.sign(t, role, v1.Control_ChangeAgent_FullMethodName, q)
		if _, err := f.server.authorize(f.ctx, v1.Control_ChangeAgent_FullMethodName, q); err == nil {
			t.Errorf("%s could forge a version", role)
		}
	}
	c := &control{auth: f.server, cfg: Config{Agents: newFakeAgents()}}
	ctx := context.WithValue(t.Context(), roleKey{}, "cli")
	if _, err := c.CheckFollows(ctx, &v1.CheckFollowsRequest{Header: f.header()}); err == nil {
		t.Fatal("ran without repository service")
	}
}

func TestGitHubBoundReply(t *testing.T) {
	f := authSetup(t)
	commit := strings.Repeat("a", 40)
	q := &v1.BuildGitHubRequest{Header: f.header(), Link: "https://github.com/acme/demo/tree/" + commit + "/folder"}
	dir := filepath.Join("/profile/sources/github.com/acme/demo", commit, "folder", ".bunker", "build-012345abcdef")
	r := &v1.GitHubProjectReply{Project: &v1.ProjectBuildReply{Directory: dir}, Source: "github.com/acme/demo@" + commit + "/folder", RequestId: q.Header.RequestId}
	if checkGitHubReply(q, r, "/profile") != nil {
		t.Fatal("valid response")
	}
	for _, bad := range []string{"/profile/other", strings.Replace(dir, commit, strings.Repeat("b", 40), 1), dir + "/child", strings.Replace(dir, "/demo/", "/other/", 1)} {
		r.Project.Directory = bad
		if checkGitHubReply(q, r, "/profile") == nil {
			t.Error("wrong directory")
		}
	}
	r.Project.Directory = dir
	r.RequestId = "another"
	if checkGitHubReply(q, r, "/profile") == nil {
		t.Error("wrong request")
	}
	q.Follow = true
	if rpc.CheckRequest(q) == nil {
		t.Error("followed fixed commit")
	}
	report := &v1.FollowReport{RequestId: "request", Results: []*v1.FollowResult{{Name: "demo", Result: "later", Reason: "private details"}}}
	if rpc.CheckGitHubReply(report) == nil {
		t.Fatal("accepted raw error")
	}
	report.Results = make([]*v1.FollowResult, rpc.MaxAgents+1)
	if rpc.CheckGitHubReply(report) == nil {
		t.Fatal("oversized report")
	}
}
