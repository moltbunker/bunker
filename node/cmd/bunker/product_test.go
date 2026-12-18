package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/buildinfo"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/projects"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

func productRoot(args ...string) (*cobra.Command, *product) {
	root := buildinfo.Command("bunker", "")
	root.AddCommand(agentsCommand())
	addControl(root)
	addBuild(root)
	return root, addProduct(root, args)
}

func runProduct(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	root, _ := productRoot(args...)
	var out, errs bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errs)
	root.SetIn(strings.NewReader(""))
	root.SetArgs(args)
	err := root.ExecuteContext(t.Context())
	return out.String(), errs.String(), err
}

// words splits an example the way a shell would, for plain and quoted words.
func words(line string) (out []string) {
	quoted := false
	word, has := "", false
	for _, r := range line {
		switch {
		case r == '"':
			quoted, has = !quoted, true
		case r == ' ' && !quoted:
			if has {
				out = append(out, word)
			}
			word, has = "", false
		default:
			word += string(r)
			has = true
		}
	}
	if has {
		out = append(out, word)
	}
	return out
}

// checkHelp requires every command in the help to explain itself and to give
// examples that name a real command, real options and accepted arguments.
func checkHelp(t *testing.T, root *cobra.Command) {
	t.Helper()
	seen := 0
	var visit func(c *cobra.Command)
	visit = func(c *cobra.Command) {
		seen++
		list := examples(c)
		if c.Short == "" || len(list) == 0 || (c.Parent() == root && c.Long == "") {
			t.Errorf("%s lacks a summary, an explanation or an example", c.CommandPath())
		}
		for _, e := range list {
			line := e[0]
			if _, after, piped := strings.Cut(line, "| "); piped {
				line = after
			}
			args := words(line)
			if len(args) < 2 || args[0] != "bunker" || e[1] == "" {
				t.Errorf("%s: example %q is not a bunker command with a note", c.CommandPath(), e[0])
				continue
			}
			// Each example gets a fresh tree, as each run of the program does.
			fresh, _ := productRoot(args[1:]...)
			if platformProduct == nil && testProduct != nil {
				fresh = testProduct(args[1:]...)
			}
			target, rest, err := fresh.Find(args[1:])
			if err != nil || !strings.HasPrefix(target.CommandPath(), c.CommandPath()) {
				t.Errorf("example %q does not reach %s", e[0], c.CommandPath())
				continue
			}
			if err := target.ParseFlags(rest); err != nil {
				t.Errorf("example %q uses an option that %s does not have", e[0], target.CommandPath())
				continue
			}
			if target.Args != nil && target.RunE != nil {
				if err := target.Args(target, target.Flags().Args()); err != nil {
					t.Errorf("example %q: %v", e[0], err)
				}
			}
		}
		for _, sub := range c.Commands() {
			if !sub.Hidden {
				visit(sub)
			}
		}
	}
	for _, c := range root.Commands() {
		if c.GroupID != "" {
			visit(c)
		} else if !c.Hidden {
			t.Errorf("%s is in the help without a group", c.Name())
		}
	}
	if seen == 0 {
		t.Fatal("no commands in the help")
	}
}

// testProduct builds the tree with the commands of a packaged build.
var testProduct func(args ...string) *cobra.Command

func TestHelpHasWorkingExamples(t *testing.T) {
	root, _ := productRoot()
	checkHelp(t, root)
}

func TestHelpIsPlainWithoutColour(t *testing.T) {
	out, _, err := runProduct(t, "--help")
	if err != nil || strings.Contains(out, "\x1b") {
		t.Fatal("help to a pipe has colour codes or failed", err)
	}
	for _, want := range []string{"MoltBunker", "Agents\n", "This computer\n", "  new ", "  ls ", "  status ", "--json", "--no-color"} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %q", want)
		}
	}
	// The older node commands still work and stay out of the help.
	for _, hidden := range []string{"lock-placement", "provider-status", "wasm", "agents "} {
		if strings.Contains(out, hidden) {
			t.Errorf("help shows %q", hidden)
		}
	}
	one, _, err := runProduct(t, "ls", "--help")
	if err != nil || strings.Contains(one, "\x1b") || !strings.Contains(one, "Examples\n") || !strings.Contains(one, "$ bunker ls --json") || !strings.Contains(one, "--all") {
		t.Fatalf("ls help:\n%s", one)
	}
	l := look{color: true}
	var colored bytes.Buffer
	root, _ := productRoot()
	writeRootHelp(&colored, root, l)
	if !strings.Contains(colored.String(), "\x1b[31mnew") {
		t.Fatal("help with colour does not mark commands red")
	}
}

func TestUnknownCommand(t *testing.T) {
	root, _ := productRoot()
	for typed, want := range map[string]string{
		"lss": "Did you mean bunker ls?", "statsu": "Did you mean bunker status?", "sho": "Did you mean bunker show?",
		"zzzzzz": "See them all with bunker --help",
	} {
		text := unknownCommand(root, []string{typed}, look{})
		if !strings.Contains(text, "There's no command called "+typed+".") || !strings.Contains(text, want) {
			t.Errorf("%s: %q", typed, text)
		}
	}
	// Anything that isn't a plain word is never repeated.
	for _, typed := range []string{"\x1b[31mls", "LS", "a b", strings.Repeat("a", 40), "$(reboot)"} {
		if text := unknownCommand(root, []string{typed}, look{}); strings.Contains(text, typed) {
			t.Errorf("repeated %q", typed)
		}
	}
	if _, _, err := runProduct(t, "lss"); err != errUnknownCommand {
		t.Fatal("unknown command gave", err)
	}
	if _, _, err := runProduct(t, "ls", "--nope"); err != errOption {
		t.Fatal("unknown option gave", err)
	}
}

// The older status and deploy keep their form when --profile names a folder.
func TestOlderFormsKeepTheirNames(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{{"status", "--profile", dir}, {"status", "--activity", "--profile=" + dir}} {
		root, _ := productRoot(args...)
		c, _, _ := root.Find(args[:1])
		if c.GroupID != "" || c.Flags().Lookup("activity") == nil {
			t.Fatalf("%v reached the new command", args)
		}
	}
	root, _ := productRoot("status")
	if c, _, _ := root.Find([]string{"status"}); c.GroupID != groupComputer {
		t.Fatal("status without --profile reached the older command")
	}
	if _, _, err := runProduct(t, "status", "--profile", dir, "extra"); err != errArguments {
		t.Fatal("older status no longer refuses its arguments the old way:", err)
	}
}

func agent(name string, state pb.Agent_State, left time.Duration, now time.Time, clones ...pb.Clone_State) *pb.Agent {
	a := &pb.Agent{Id: bytes.Repeat([]byte{byte(len(name))}, 32), Name: name, State: state, Routes: []string{"upper"},
		CreatedUnix: uint64(now.Add(left - time.Hour).Unix()), ExpiresUnix: uint64(now.Add(left).Unix())}
	for i, s := range clones {
		a.Clones = append(a.Clones, &pb.Clone{Slot: uint32(i + 1), State: s})
	}
	return a
}

func TestAgentWords(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for d, want := range map[time.Duration]string{0: "none", 20 * time.Second: "under a minute", 90 * time.Second: "1 minute",
		59 * time.Minute: "59 minutes", 3 * time.Hour: "3 hours", 30 * time.Hour: "30 hours", 21 * 24 * time.Hour: "21 days"} {
		if got := span(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
	s, f, r := pb.Clone_STATE_SERVING, pb.Clone_STATE_FAILED, pb.Clone_STATE_REPLACING
	alive := agent("alive", pb.Agent_STATE_SERVING, 40*time.Minute, now, s, s, s)
	hurt := agent("hurt", pb.Agent_STATE_DEGRADED, 4*time.Minute, now, s, r, s)
	dead := agent("dead", pb.Agent_STATE_STARTING, 40*time.Minute, now, f, f, f)
	if !isAlive(alive) || !isAlive(hurt) || isAlive(dead) || aliveClones(hurt) != 2 {
		t.Fatal("alive counted wrong")
	}
	// Three failed clones are never shown as an agent that is starting.
	if agentWords(dead) != "could not start" || agentWords(alive) != "alive" {
		t.Fatal(agentWords(dead), agentWords(alive))
	}
	if _, low := runtimeLeft(alive, now); low {
		t.Fatal("40 of 60 minutes counted as low")
	}
	if text, low := runtimeLeft(hurt, now); !low || text != "4 minutes" {
		t.Fatal(text, low)
	}
	got := strings.Join(notes([]*pb.Agent{alive, hurt, dead}, now), "\n")
	for _, want := range []string{"hurt: clone 2 went dark, a new clone is starting.", "hurt has 4 minutes of runtime left.", "dead: clone 1 went dark"} {
		if !strings.Contains(got, want) {
			t.Errorf("notes lack %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "alive") && strings.Contains(got, "alive:") {
		t.Error("a healthy agent has a note")
	}

	var list, detail bytes.Buffer
	writeList(&list, look{}, []*pb.Agent{alive, hurt, dead}, now)
	writeDetail(&detail, look{}, hurt, now)
	if text := list.String() + detail.String(); strings.Contains(text, "\x1b") || strings.Contains(text, "signature") {
		t.Fatal("plain output has colour codes, or says an agent waits for a signature")
	}
	for _, want := range []string{"●●● 3 of 3", "●●○ 2 of 3", "○○○ 0 of 3", "could not start", "▲ hurt has 4 minutes"} {
		if !strings.Contains(list.String(), want) {
			t.Errorf("list lacks %q in:\n%s", want, list.String())
		}
	}
	for _, want := range []string{"hurt  2 of 3 clones alive", "Clone 2       ▲ went dark, a new clone is starting", "Runtime left  4 minutes", "Answers to    upper"} {
		if !strings.Contains(detail.String(), want) {
			t.Errorf("detail lacks %q in:\n%s", want, detail.String())
		}
	}
	view := viewAgents([]*pb.Agent{hurt}, now)[0]
	raw, _ := json.Marshal(view)
	for _, want := range []string{`"name":"hurt"`, `"clones_alive":2`, `"clones_total":3`, `"alive":true`, `"seconds_left":240`, `"state":"degraded"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("JSON lacks %s in %s", want, raw)
		}
	}
	// With the node off nothing is called alive.
	if h := headline(nodeView{Daemon: "off", Agents: 3, AgentsAlive: 3}); strings.Contains(h, "alive") {
		t.Fatal(h)
	}
	if h := headline(nodeView{Daemon: "on", Agents: 3, AgentsAlive: 2}); h != "2 of 3 agents are alive." {
		t.Fatal(h)
	}
}

func TestLogo(t *testing.T) {
	if (look{color: true}).logo(logoSmall, false) != nil {
		t.Fatal("drew pixels without enough colours")
	}
	for _, colours := range []int{256, 1 << 24} {
		l := look{color: true, pixels: colours}
		open, shut := l.logo(logoSmall, false), l.logo(logoSmall, true)
		if len(open) != 11 || len(l.logo(logoLarge, false)) != 17 || strings.Join(open, "") == strings.Join(shut, "") {
			t.Fatal("logo has the wrong height, or its eyes don't close", colours)
		}
	}
	plain := (look{}).plainLogo()
	if len(plain) != 19 || strings.Contains(strings.Join(plain, ""), "\x1b") || !strings.Contains(strings.Join(plain, ""), "OOOO") {
		t.Fatal("plain logo changed")
	}
	if red := (look{color: true}).plainLogo(); !strings.Contains(strings.Join(red, ""), "\x1b[31mOOOO") {
		t.Fatal("plain logo has no red eyes where colour works")
	}
}

type projectHost struct{ api.AgentHost }

func projectNodeDir(t *testing.T) string {
	t.Helper()
	base, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "bk-new-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startProjectNode(t *testing.T, dir string) {
	t.Helper()
	startAuthoringNode(t, dir, nil)
}
func startAuthoringNode(t *testing.T, dir string, github api.GitHubProjects, recipes ...string) {
	t.Helper()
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
	pin, err := db.PeerPin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if pin == nil {
		pin = testkit.NewSigner(t).Public
	}
	if err := db.BindPeer(t.Context(), pin); err != nil {
		t.Fatal(err)
	}
	builder, _ := github.(api.Builder)
	server, err := api.Start(api.Config{Dir: p.Dir(), State: db, Agents: projectHost{}, GitHub: github, Builder: builder,
		Diagnostics: func(context.Context) (*pb.DiagnosticsReply, error) {
			return &pb.DiagnosticsReply{Recipes: recipes, MemoryKnown: true, MemoryFree: 3 << 30, DiskKnown: true, DiskFree: 1 << 30}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
}

func TestNewNeedsRunningNode(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	if _, _, err := runProduct(t, "--node", filepath.Join(dir, "missing"), "new", "demo", "--lang", "rust", "--dir", dir); err == nil {
		t.Error("created project offline")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("offline request wrote files")
	}
}

func TestNewRetryAfterRestart(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := filepath.Join(t.TempDir(), "projects")
	node := projectNodeDir(t)
	args := []string{"--node", node, "new", "demo", "--lang", "rust", "--dir", dir, "--id", "retry-one", "--json"}
	var original string
	if !t.Run("first", func(t *testing.T) {
		startProjectNode(t, node)
		var err error
		original, _, err = runProduct(t, args...)
		if err != nil {
			t.Fatal(err)
		}
	}) {
		return
	}
	source := filepath.Join(dir, "demo", "agent.rs")
	if err := os.WriteFile(source, []byte("edited"), 0600); err != nil {
		t.Fatal(err)
	}
	startProjectNode(t, node)
	out, _, err := runProduct(t, args...)
	if err != nil || out != original {
		t.Fatal("did not replay original result", err)
	}
	if got, err := os.ReadFile(source); err != nil || string(got) != "edited" {
		t.Fatal("retry replaced edits")
	}
	args[3] = "other"
	if _, _, err := runProduct(t, args...); err == nil {
		t.Fatal("reused ID for different project")
	}
	if _, err := os.Lstat(filepath.Join(dir, "other")); !os.IsNotExist(err) {
		t.Fatal("retry created another project")
	}
}

func TestNewMakesAnAgentFolder(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	node := projectNodeDir(t)
	startProjectNode(t, node)
	runNew := func(args ...string) (string, string, error) {
		return runProduct(t, append([]string{"--node", node}, args...)...)
	}
	for _, lang := range starterLanguages {
		name := "agent-" + lang.id
		out, _, err := runNew("new", name, "--lang", lang.id, "--dir", dir, "--json")
		if err != nil {
			t.Fatal(lang.id, err)
		}
		var made struct {
			Folder, Language string
			Files            []string
		}
		if json.Unmarshal([]byte(out), &made) != nil || made.Folder != filepath.Join(dir, name) || len(made.Files) != 2 {
			t.Fatal(lang.id, out)
		}
		raw, err := os.ReadFile(filepath.Join(dir, name, projectFile))
		var pr project
		if err != nil || json.Unmarshal(raw, &pr) != nil || pr.Name != name || pr.Language != lang.id || pr.Source != lang.file ||
			pr.Test != (projects.Test{Route: "upper", Input: "hello bunker", Reply: "HELLO BUNKER"}) {
			t.Fatal(lang.id, string(raw))
		}
		source, err := os.ReadFile(filepath.Join(dir, name, lang.file))
		if err != nil || len(source) == 0 {
			t.Fatal(lang.id, "no source")
		}
		// The starters are the SDK examples, byte for byte.
		sdk := filepath.Join("..", "..", "..", "sdk", lang.id, "local-agent", lang.file)
		if lang.id == "c" {
			sdk = filepath.Join("..", "..", "..", "sdk", "c", "examples", "transform.c")
		}
		if want, err := os.ReadFile(sdk); err != nil || !bytes.Equal(want, source) {
			t.Errorf("%s starter differs from %s", lang.id, sdk)
		}
		if info, _ := os.Stat(filepath.Join(dir, name)); info.Mode().Perm() != 0700 {
			t.Error("folder is open to others")
		}
	}
	if _, _, err := runNew("new", "agent-c", "--lang", "c", "--dir", dir); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatal("overwrote a folder:", err)
	}
	for _, args := range [][]string{{"new", "Bad_Name", "--lang", "c"}, {"new", "x", "--lang", "cobol", "--dir", dir}, {"new", "y", "--dir", dir}, {"new"}} {
		if _, _, err := runNew(args...); err == nil {
			t.Fatal("accepted", args)
		}
	}
	if left, _ := os.ReadDir(dir); len(left) != len(starterLanguages) {
		t.Fatal("a refused request left a folder")
	}
	out, _, err := runNew("new", "plain", "--lang", "python", "--dir", dir)
	if err != nil || strings.Contains(out, "\x1b") || !strings.Contains(out, "Made plain, a small agent in Python.") || !strings.Contains(out, "bunker deploy "+filepath.Join(dir, "plain")) {
		t.Fatal(out, err)
	}
}

func TestQuestionsNeedATerminalOrYes(t *testing.T) {
	root, p := productRoot()
	root.SetIn(strings.NewReader("y\n"))
	if ok, err := p.confirm(root, "Sure?"); ok || err == nil {
		t.Fatal("a pipe answered a question")
	}
	p.yes = true
	if ok, err := p.confirm(root, "Sure?"); !ok || err != nil {
		t.Fatal("--yes did not skip the question")
	}
}
