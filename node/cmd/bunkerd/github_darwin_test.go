//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"bunker.local/node/internal/api"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// privateTestDir is a folder the access checks accept: /private/tmp carries
// no shared access rules, unlike the per-user temporary folder.
func privateTestDir(t *testing.T) string {
	dir, err := os.MkdirTemp("/private/tmp", "bk-github-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// gitHubStandIn serves one repository the way the two GitHub hosts do, and
// remembers every path that was asked for.
type gitHubStandIn struct {
	mu    sync.Mutex
	asked []string
	files map[string]string // path below the commit → content
	head  string
	api   func(w http.ResponseWriter) bool // answers the commit lookup itself when it returns true
}

func (g *gitHubStandIn) serve(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.asked = append(g.asked, r.URL.Path)
		g.mu.Unlock()
		if rest, ok := strings.CutPrefix(r.URL.Path, "/api/repos/moltbunker/prover/commits/"); ok {
			if r.Header.Get("Accept") != "application/vnd.github.sha" || r.Header.Get("User-Agent") != "bunker" {
				http.Error(w, "wrong headers", http.StatusBadRequest)
			} else if g.api != nil && g.api(w) {
			} else if rest == "HEAD" || rest == "main" {
				_, _ = w.Write([]byte(g.head))
			} else {
				http.Error(w, "No commit found", http.StatusUnprocessableEntity)
			}
			return
		}
		if rest, ok := strings.CutPrefix(r.URL.Path, "/raw/moltbunker/prover/"+g.head+"/"); ok {
			if body, ok := g.files[rest]; ok {
				_, _ = w.Write([]byte(body))
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(server.Close)
	testGitHub = server.URL
	t.Cleanup(func() { testGitHub = "" })
}

func (g *gitHubStandIn) requests() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := slices.Clone(g.asked)
	g.asked = nil
	return out
}

func TestFetchGitHub(t *testing.T) {
	const project = `{"name":"prover","language":"c","source":"agent.c","test":{"route":"upper","input":"a","reply":"A"}}`
	head := strings.Repeat("c0ffee", 7)[:40]
	g := &gitHubStandIn{head: head, files: map[string]string{
		"bunker.json": project, "agent.c": "int main;",
		// Never asked for: nothing but the two files is read, let alone run.
		"install.sh": "#!/bin/sh\nexit 1\n", "Makefile": "all:\n\tfalse\n", "package.json": `{"scripts":{"postinstall":"false"}}`,
		"agents/two/bunker.json": project, "agents/two/agent.c": "int two;",
	}}
	g.serve(t)
	// The folder has to sit under a path with no shared access rules.
	root := filepath.Join(privateTestDir(t), "sources")
	accept := func(raw []byte) (string, error) {
		pr, err := parseProject(raw)
		return pr.Source, err
	}
	ctx := context.Background()
	link := gitHubLink{Owner: "moltbunker", Repo: "prover"}

	got, err := fetchGitHub(ctx, link, root, accept)
	if err != nil {
		t.Fatal(err)
	}
	if got.commit != head || got.name() != "github.com/moltbunker/prover@"+head ||
		got.dir != filepath.Join(root, "github.com", "moltbunker", "prover", head) {
		t.Fatalf("fetched %+v", got)
	}
	if asked := g.requests(); !slices.Equal(asked, []string{
		"/api/repos/moltbunker/prover/commits/HEAD", "/raw/moltbunker/prover/" + head + "/bunker.json", "/raw/moltbunker/prover/" + head + "/agent.c"}) {
		t.Fatalf("asked GitHub for %v", asked)
	}
	entries, _ := os.ReadDir(got.dir)
	if len(entries) != 2 {
		t.Fatalf("kept %d files", len(entries))
	}
	for name, want := range map[string]string{"bunker.json": project, "agent.c": "int main;"} {
		info, err := os.Lstat(filepath.Join(got.dir, name))
		data, _ := os.ReadFile(filepath.Join(got.dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || string(data) != want {
			t.Fatalf("%s was kept as %v %q", name, info, data)
		}
	}
	if pr, err := readProject(got.dir); err != nil || pr.Name != "prover" {
		t.Fatalf("the kept project doesn't read back: %v", err)
	}

	// A branch and a folder. The same version twice replaces the same files.
	link.Ref, link.Folder = "main", "agents/two"
	for range 2 {
		got, err = fetchGitHub(ctx, link, root, accept)
		if err != nil || got.name() != "github.com/moltbunker/prover@"+head+"/agents/two" ||
			got.dir != filepath.Join(root, "github.com", "moltbunker", "prover", head, "agents", "two") {
			t.Fatalf("fetched %+v, %v", got, err)
		}
	}
	g.requests()

	// An exact commit needs no lookup.
	link = gitHubLink{Owner: "moltbunker", Repo: "prover", Ref: head}
	if _, err = fetchGitHub(ctx, link, root, accept); err != nil {
		t.Fatal(err)
	}
	if asked := g.requests(); len(asked) != 2 || strings.Contains(asked[0], "/api/") {
		t.Fatalf("an exact commit asked for %v", asked)
	}

	// A project that is refused costs one small file. Its source is never
	// fetched and nothing is kept.
	other := filepath.Join(privateTestDir(t), "sources")
	refuse := errors.New("can't build that")
	if _, err = fetchGitHub(ctx, link, other, func([]byte) (string, error) { return "", refuse }); !errors.Is(err, refuse) {
		t.Fatalf("a refused project gave %v", err)
	}
	if asked := g.requests(); len(asked) != 1 || !strings.HasSuffix(asked[0], "/bunker.json") {
		t.Fatalf("a refused project asked for %v", asked)
	}
	if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused project left a folder behind")
	}

	failures := []struct {
		name  string
		setup func()
		link  gitHubLink
		want  string
	}{
		{"an unknown branch", func() {}, gitHubLink{Owner: "moltbunker", Repo: "prover", Ref: "nope"}, "no public repository or version"},
		{"an unknown repository", func() {}, gitHubLink{Owner: "moltbunker", Repo: "other"}, "no public repository or version"},
		{"a folder without a project", func() {}, gitHubLink{Owner: "moltbunker", Repo: "prover", Folder: "docs"}, "no bunker.json in docs"},
		{"a missing source", func() { delete(g.files, "agent.c") }, gitHubLink{Owner: "moltbunker", Repo: "prover"}, "has no agent.c beside bunker.json"},
		{"an empty source", func() { g.files["agent.c"] = "" }, gitHubLink{Owner: "moltbunker", Repo: "prover"}, "agent.c is empty"},
		{"a source over 64 KiB", func() { g.files["agent.c"] = strings.Repeat("a", 64<<10+1) }, gitHubLink{Owner: "moltbunker", Repo: "prover"}, "too large"},
		{"a project file over 64 KiB", func() { g.files["bunker.json"] = strings.Repeat(" ", 64<<10+1) }, gitHubLink{Owner: "moltbunker", Repo: "prover"}, "too large"},
		{"a source in another folder", func() {
			g.files["bunker.json"] = strings.Replace(project, `"agent.c"`, `"../agent.c"`, 1)
		}, gitHubLink{Owner: "moltbunker", Repo: "prover"}, errProject.Error()},
		{"a version that is no commit", func() { g.api = func(w http.ResponseWriter) bool { _, _ = w.Write([]byte("main")); return true } },
			gitHubLink{Owner: "moltbunker", Repo: "prover"}, "one exact version"},
		{"a repository that moved", func() {
			g.api = func(w http.ResponseWriter) bool {
				w.Header().Set("Location", testGitHub+"/api/repos/moltbunker/prover/commits/main")
				w.WriteHeader(http.StatusMovedPermanently)
				return true
			}
		}, gitHubLink{Owner: "moltbunker", Repo: "prover"}, "has moved"},
		{"a rate limit", func() { g.api = func(w http.ResponseWriter) bool { w.WriteHeader(http.StatusForbidden); return true } },
			gitHubLink{Owner: "moltbunker", Repo: "prover"}, "limiting requests"},
	}
	for _, f := range failures {
		g.files["bunker.json"], g.files["agent.c"], g.api = project, "int main;", nil
		f.setup()
		g.requests()
		fresh := filepath.Join(privateTestDir(t), "sources")
		_, err := fetchGitHub(ctx, f.link, fresh, accept)
		if err == nil || !strings.Contains(err.Error(), f.want) {
			t.Errorf("%s gave %v, want %q", f.name, err, f.want)
		}
		if _, err := os.Lstat(fresh); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s left a folder behind", f.name)
		}
		if f.name == "a repository that moved" {
			if asked := g.requests(); len(asked) != 1 {
				t.Errorf("followed a redirect: %v", asked)
			}
		}
	}

	// A project in a language Bunker doesn't build is refused by the same
	// check that reads a local folder.
	if _, err := parseProject([]byte(strings.Replace(project, `"c"`, `"cobol"`, 1))); !errors.Is(err, errProject) {
		t.Errorf("an unsupported language gave %v", err)
	}
}

func TestRepositoryService(t *testing.T) {
	f := newAgentFixture(t)
	h := f.open(t)
	ctx := t.Context()
	req := f.request("repository-1", 600)
	repo := "github.com/moltbunker/prover"
	req.Source = repo + "@" + strings.Repeat("a", 40)
	a, _ := f.prepare(t, h, req)
	id, release := [32]byte(a.Id), [32]byte(a.Release)
	cfg := api.Config{Dir: f.profile, Agents: h}
	installGitHub(&cfg)
	if cfg.GitHub != nil || h.look != nil {
		t.Fatal("enabled repository service without a build kit")
	}
	cfg.Builder = &macBuilder{}
	installGitHub(&cfg)
	s, ok := cfg.GitHub.(*repositoryService)
	if !ok || h.look == nil {
		t.Fatal("did not install scheduled checks")
	}
	g := &gitHubStandIn{head: strings.Repeat("b", 40), files: map[string]string{
		"bunker.json": `{"name":"demo","language":"c","source":"agent.c","test":{"route":"upper","input":"a","reply":"A"}}`,
		"agent.c":     "sample",
	}}
	g.serve(t)
	s.accept = func(raw []byte) (string, error) { p, err := parseProject(raw); return p.Source, err }
	var calls int
	var fail error
	s.build = func(ctx context.Context, dir string) (*v1.ProjectBuildReply, error) {
		calls++
		if fail != nil {
			return nil, fail
		}
		if _, err := readProject(dir); err != nil {
			return nil, err
		}
		return &v1.ProjectBuildReply{Directory: filepath.Join(dir, ".bunker", "build-012345abcdef"), Name: "demo", Input: "a"}, nil
	}
	q := &v1.BuildGitHubRequest{Header: &v1.Header{}, Link: repo, Follow: true}
	got, err := s.BuildGitHub(ctx, q)
	if err != nil || got.Source != repo+"@"+g.head || got.Branch != "HEAD" || calls != 1 {
		t.Fatal("did not pin build", err)
	}
	g.requests()
	if results, err := s.CheckFollows(ctx); err != nil || len(results.Results) != 0 || len(g.requests()) != 0 {
		t.Fatal("checked without an opt-in")
	}
	if _, err := h.Follow(ctx, id, release, "main", "", false); err != nil {
		t.Fatal(err)
	}
	s.busy.Lock()
	_, err = s.CheckFollows(ctx)
	s.busy.Unlock()
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatal("overlapping service calls")
	}
	fail = status.Error(codes.ResourceExhausted, "busy")
	h.look(ctx)
	if h.show(h.agents[id]).Update != "" || calls != 2 {
		t.Fatal("recorded transient build error")
	}
	fail = nil
	h.look(ctx)
	after := h.show(h.agents[id])
	if !after.UpdateBuilt || after.Update != got.Source || calls != 3 || after.Source != req.Source ||
		after.State != a.State || !slices.Equal(after.Release, a.Release) {
		t.Fatal("scheduled check must only note the new version")
	}
	g.requests()
	report, err := s.CheckFollows(ctx)
	if err != nil || len(report.Results) != 1 || report.Results[0].Result != "built" || calls != 3 || len(g.requests()) != 1 {
		t.Fatal("manual check rebuilt a scheduled version", err)
	}
	if _, err := h.Follow(ctx, id, release, "HEAD", "", false); err != nil {
		t.Fatal(err)
	}
	fail = status.Error(codes.FailedPrecondition, "invalid project")
	for range 2 {
		report, err := s.CheckFollows(ctx)
		if err != nil || len(report.Results) != 1 || report.Results[0].Result != "not_built" || calls != 4 {
			t.Fatal("did not cache a refused build", err)
		}
	}
	if _, err := h.Follow(ctx, id, release, "", "", false); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if r, err := s.CheckFollows(cancelled); r != nil || status.Code(err) != codes.Canceled {
		t.Fatal("ignored cancellation")
	}
}

func TestRepositoryRefusesCacheLink(t *testing.T) {
	g := &gitHubStandIn{head: strings.Repeat("d", 40), files: map[string]string{"bunker.json": "project", "agent.c": "source"}}
	g.serve(t)
	root := filepath.Join(privateTestDir(t), "sources")
	other := privateTestDir(t)
	if err := os.Symlink(other, root); err != nil {
		t.Fatal(err)
	}
	link := gitHubLink{Owner: "moltbunker", Repo: "prover"}
	if _, err := fetchGitHub(t.Context(), link, root, func([]byte) (string, error) { return "agent.c", nil }); err == nil {
		t.Fatal("followed a cache link")
	}
	if files, err := os.ReadDir(other); err != nil || len(files) != 0 {
		t.Fatal("wrote through cache link")
	}
}
