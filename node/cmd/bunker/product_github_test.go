//go:build darwin

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func TestGitHubLinks(t *testing.T) {
	commit := strings.Repeat("ab", 20)
	for arg, want := range map[string]rpc.GitHubLink{
		"https://github.com/moltbunker/prover":                         {Owner: "moltbunker", Repo: "prover"},
		"https://github.com/moltbunker/prover/":                        {Owner: "moltbunker", Repo: "prover"},
		"https://github.com/moltbunker/prover.git":                     {Owner: "moltbunker", Repo: "prover"},
		"github.com/moltbunker/prover":                                 {Owner: "moltbunker", Repo: "prover"},
		"https://github.com/a/b/tree/main":                             {Owner: "a", Repo: "b", Ref: "main"},
		"https://github.com/a/b/tree/v1.2/agents/prover":               {Owner: "a", Repo: "b", Ref: "v1.2", Folder: "agents/prover"},
		"https://github.com/a/b/commit/" + commit:                      {Owner: "a", Repo: "b", Ref: commit},
		"https://github.com/a/b/tree/" + commit + "/agents/prover_two": {Owner: "a", Repo: "b", Ref: commit, Folder: "agents/prover_two"},
	} {
		if got, err := rpc.ParseGitHubLink(arg); err != nil || got != want {
			t.Errorf("%s gave %+v, %v", arg, got, err)
		}
	}
	for _, arg := range []string{
		"http://github.com/a/b",               // not https
		"https://gitlab.com/a/b",              // another host
		"https://github.com.evil.test/a/b",    // a look-alike host
		"https://user@github.com/a/b",         // a name before the host
		"https://github.com/a",                // no repository
		"https://github.com/a/..",             // climbs out
		"https://github.com/a/b/tree/main/..", // climbs out of the repository
		"https://github.com/a/b/tree/main/.github",
		"https://github.com/a/b/blob/main/agent.c",
		"https://github.com/a/b/commit/abc123",
		"https://github.com/a/b?ref=main",
		"https://github.com/a/b#readme",
		"https://github.com/a/b/tree/main/%2e%2e",
		"https://github.com/-a/b",
		"ssh://git@github.com/a/b",
	} {
		if got, err := rpc.ParseGitHubLink(arg); err == nil {
			t.Errorf("accepted %s as %+v", arg, got)
		}
	}
	if isLink("./prover") || isLink("prover") || isLink("/tmp/github.com/a") || !isLink("https://example.com/a/b") || !isLink("github.com/a/b") {
		t.Error("mistook a folder for a link, or a link for a folder")
	}
}

func TestDescribeSource(t *testing.T) {
	commit := strings.Repeat("ab", 20)
	for source, want := range map[string]string{
		"github.com/a/b@" + commit:                    "github.com/a/b, commit abababababab",
		"github.com/a/b@" + commit + "/agents/prover": "github.com/a/b, commit abababababab, folder agents/prover",
	} {
		if got := describeSource(source); got != want {
			t.Errorf("%s reads %q", source, got)
		}
	}
}

type projectRepositories struct{ dir string }

func (g projectRepositories) BuildGitHub(ctx context.Context, q *pb.BuildGitHubRequest) (*pb.GitHubProjectReply, error) {
	pin := strings.Repeat("a", 40)
	return &pb.GitHubProjectReply{
		Project: &pb.ProjectBuildReply{Directory: filepath.Join(g.dir, "sources", "github.com", "acme", "demo", pin, ".bunker", "build-012345abcdef"), Name: "demo", Input: "hi"},
		Source:  "github.com/acme/demo@" + pin, Branch: "HEAD",
	}, nil
}
func (g projectRepositories) CheckFollows(ctx context.Context) (*pb.FollowReport, error) {
	return &pb.FollowReport{}, nil
}

func TestGitHubCLI(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	node := projectNodeDir(t)
	startAuthoringNode(t, node, projectRepositories{node})
	p := &product{dir: node, json: true}
	got, err := p.control().buildGitHub(t.Context(), "https://github.com/acme/demo", true)
	if err != nil || got.GetProject().GetName() != "demo" || got.Branch != "HEAD" {
		t.Fatal("repository build", err)
	}
	if _, err := p.control().buildGitHub(t.Context(), "https://github.com/acme/other", true); err == nil {
		t.Fatal("accepted another repository")
	}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	var out bytes.Buffer
	cmd.SetOut(&out)
	if err := p.lookNow(cmd); err != nil || strings.TrimSpace(out.String()) != "[]" {
		t.Fatal("empty report", err, out.String())
	}
}
