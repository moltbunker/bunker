//go:build integration && darwin

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/observe"
	"bunker.local/node/internal/records"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

// recStep is one stored record and the folder it was found in.
type recStep struct {
	observe.Step
	dir string
}

func (s recStep) took() time.Duration { return s.End.Sub(s.Start) }

func (s recStep) String() string {
	return fmt.Sprintf("%s %s %s in %s (trace %s span %s parent %s request %s words %v numbers %v link %s/%s)",
		filepath.Base(filepath.Dir(s.dir)), s.Name, s.Outcome, s.took().Round(time.Millisecond), s.Trace, s.Span, s.Parent, s.Request, s.Words, s.Numbers, s.LinkTrace, s.LinkSpan)
}

// recSteps reads every logs folder under a node's profile: its own and
// those of its clones.
func recSteps(root string) []recStep {
	var out []recStep
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || d.Name() != "logs" {
			return nil
		}
		for _, line := range observe.Stored(path) {
			if s, ok := observe.Read(line); ok {
				out = append(out, recStep{s, path})
			}
		}
		return fs.SkipDir
	})
	return out
}

func recFind(steps []recStep, match func(recStep) bool) (out []recStep) {
	for _, s := range steps {
		if match(s) {
			out = append(out, s)
		}
	}
	return out
}

type recProc struct {
	pid, ppid int
	comm      string
}

// recProcs lists this user's processes without starting one.
func recProcs() map[int]recProc {
	list, err := unix.SysctlKinfoProcSlice("kern.proc.uid", os.Getuid())
	out := map[int]recProc{}
	if err != nil {
		return out
	}
	for _, k := range list {
		out[int(k.Proc.P_pid)] = recProc{int(k.Proc.P_pid), int(k.Eproc.Ppid), unix.ByteSliceToString(k.Proc.P_comm[:])}
	}
	return out
}

// recBelow lists the processes started, at any depth, by pid.
func recBelow(all map[int]recProc, pid int) (out []recProc) {
	for _, p := range all {
		for up, n := p.ppid, 0; up > 1 && n < 16; up, n = all[up].ppid, n+1 {
			if up == pid {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

// recClones are the clone processes that a node started.
func recClones(node int) (out []recProc) {
	for _, p := range recProcs() {
		if p.ppid == node && p.comm == "bunkerd" {
			out = append(out, p)
		}
	}
	return out
}

// recWorker tells a worker from the other programs that a clone starts:
// its launcher, the sandbox it enters and the worker itself are one
// process. A copy of the clone that has not yet become the program it
// starts, such as the tools that check a signature or measure the
// computer, is left alone.
func recWorker(p recProc) bool {
	if p.comm == "sandbox-exec" || p.comm == "worker" {
		return true
	}
	args, err := unix.SysctlRaw("kern.procargs2", p.pid)
	return p.comm == "bunkerd" && err == nil && bytes.Contains(args, []byte("\x00--bunker-private-darwin-launcher\x00"))
}

// recStall stops every worker that a clone of node starts from now on
// until the returned function is called. That lets them go again and says
// what was stopped. Only the processes under this test's node are touched.
func recStall(t *testing.T, node int) (release func() []string) {
	t.Helper()
	stop, done := make(chan struct{}), make(chan map[int]recProc, 1)
	go func() {
		held := map[int]recProc{}
		for {
			select {
			case <-stop:
				done <- held
				return
			default:
			}
			all := recProcs()
			for _, clone := range all {
				if clone.ppid != node || clone.comm != "bunkerd" {
					continue
				}
				for _, p := range recBelow(all, clone.pid) {
					if _, ok := held[p.pid]; ok || !recWorker(p) {
						continue
					}
					if syscall.Kill(p.pid, syscall.SIGSTOP) == nil {
						held[p.pid] = p
					}
				}
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	var stopped []string
	released := false
	release = func() []string {
		if released {
			return stopped
		}
		released = true
		close(stop)
		held := <-done
		all := recProcs()
		mine := map[int]bool{}
		for _, p := range recBelow(all, node) {
			mine[p.pid] = true
		}
		for pid, p := range held {
			stopped = append(stopped, p.comm)
			if mine[pid] && all[pid].comm == p.comm {
				_ = syscall.Kill(pid, syscall.SIGCONT)
			}
		}
		// The ones that were let go finish or are ended by their clone.
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			left := 0
			all := recProcs()
			for pid, p := range held {
				if q, ok := all[pid]; ok && q.comm == p.comm {
					left++
				}
			}
			if left == 0 {
				break
			}
		}
		slices.Sort(stopped)
		return stopped
	}
	t.Cleanup(func() { release() })
	return release
}

// recForms are the ways a secret could be written: as it is, as hex and as
// base64, standard or for URLs, wherever it starts in a longer text.
func recForms(secret []byte) [][]byte {
	out := [][]byte{secret, []byte(hex.EncodeToString(secret)), []byte(strings.ToUpper(hex.EncodeToString(secret)))}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
		for k := range 3 {
			if k < len(secret) {
				s := secret[k:]
				if n := len(s) / 3 * 3; n >= 6 {
					out = append(out, []byte(enc.EncodeToString(s[:n])))
				}
			}
		}
	}
	return out
}

// recLeaks lists where any secret appears in any of the texts.
func recLeaks(secrets map[string][]byte, short map[string]string, texts map[string][]byte) (found []string) {
	for name, text := range texts {
		for what, secret := range secrets {
			for i, form := range recForms(secret) {
				if bytes.Contains(text, form) {
					found = append(found, fmt.Sprintf("%s holds %s (form %d)", name, what, i))
				}
			}
		}
		for what, word := range short {
			if regexp.MustCompile(`(^|[^A-Za-z0-9])` + regexp.QuoteMeta(word) + `($|[^A-Za-z0-9])`).Match(text) {
				found = append(found, fmt.Sprintf("%s holds %s", name, what))
			}
		}
	}
	slices.Sort(found)
	return found
}

// recNode starts and stops one node program for these tests.
type recNode struct {
	t      *testing.T
	ctx    context.Context
	daemon string
	*testDaemon
}

func (n *recNode) start(args ...string) {
	n.t.Helper()
	n.args = args
	n.cmd = exec.Command(n.daemon, append([]string{"run", "--profile", n.dir}, args...)...)
	n.cmd.Env, n.cmd.Dir = []string{}, "/"
	n.cmd.Stdout, n.cmd.Stderr = n.testDaemon, n.testDaemon
	if err := n.cmd.Start(); err != nil {
		n.t.Fatal(err)
	}
	for end := time.Now().Add(30 * time.Second); !nodeAnswers(n.ctx, agentControl{n.dir}); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			n.t.Fatalf("%s did not answer. It wrote: %s", n.name, n.said())
		}
	}
}

func (n *recNode) stop() time.Duration {
	n.t.Helper()
	if n.cmd == nil {
		return 0
	}
	began := time.Now()
	_ = n.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { _ = n.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		_ = n.cmd.Process.Kill()
		n.t.Error(n.name, "did not stop")
	}
	n.cmd = nil
	return time.Since(began)
}

// recAgent is one deployed agent and what the owner signed for it.
type recAgent struct {
	id, release      []byte
	route            string
	expected         string
	signed, approval []byte
	took             time.Duration
}

// recDeploy takes a tested build to three serving clones on this node, with
// the owner's two signatures made by a throwaway key.
func recDeploy(t *testing.T, ctx context.Context, c agentControl, build string, key ed25519.PrivateKey) recAgent {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(build, "agent.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(build, "receipt.json"))
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := wasmapp.ParseReceipt(raw)
	input := []byte("xyz")
	if err != nil || receipt.Input != buildHex(sha256.Sum256(input)) {
		t.Fatal("not the build that was tested with this input", err)
	}
	terms, err := c.deploymentTerms(ctx, &pb.DeploymentTermsRequest{Scope: "deploy", Minutes: 60})
	if err != nil {
		t.Fatal("deployment terms:", err)
	}
	d := agentDeployment{request: rand.Text(), name: "shift", build: build, component: sha256.Sum256(data), receipt: sha256.Sum256(raw),
		owner: [32]byte(key.Public().(ed25519.PublicKey)), input: input, seconds: terms.Seconds, memory: terms.MemoryBytes, size: len(data)}
	began := time.Now()
	draft, err := c.prepare(ctx, d)
	if err != nil {
		t.Fatal("prepare:", err)
	}
	a := recAgent{id: draft.Agent.Id, release: draft.Agent.Release, route: receipt.Route, expected: receipt.Expected}
	if a.signed, err = records.Seal(key, draft.ReleasePayload); err != nil {
		t.Fatal(err)
	}
	if _, err := c.enroll(ctx, a.id, a.release, a.signed); err != nil {
		t.Fatal("enroll:", err)
	}
	if _, err := c.until(ctx, [32]byte(a.id), pb.Agent_STATE_READY); err != nil {
		t.Fatal("ready:", err)
	}
	proof, err := c.prove(ctx, a.id, a.release)
	if err != nil {
		t.Fatal("prove:", err)
	}
	r, err := wasmapp.VerifyRelease(a.signed, d.owner, [32]byte(a.release), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := r.Activation(time.Now())
	if activation := sha256.Sum256(payload); err != nil || !bytes.Equal(proof.Activation, activation[:]) {
		t.Fatal("the proof names another activation", err)
	}
	if a.approval, err = records.Seal(key, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := c.activate(ctx, a.id, a.release, a.approval); err != nil {
		t.Fatal("activate:", err)
	}
	if got, err := c.until(ctx, [32]byte(a.id), pb.Agent_STATE_SERVING); err != nil || aliveClones(got) != 3 {
		t.Fatal("three serving clones:", got.GetClones(), err)
	}
	a.took = time.Since(began)
	return a
}

// recAsk asks the agent under a request ID that the caller chose.
func recAsk(ctx context.Context, dir string, a recAgent, request string, input []byte) (*pb.AgentAnswer, error) {
	client, err := api.Dial(ctx, dir, "cli")
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.QueryAgent(ctx, &pb.QueryAgentRequest{Header: client.Header(request), Agent: a.id, Release: a.release, Route: a.route, Input: input})
}

// recServing waits until all three clones serve again.
func recServing(t *testing.T, ctx context.Context, c agentControl, a recAgent) {
	t.Helper()
	for end := time.Now().Add(90 * time.Second); ; time.Sleep(time.Second) {
		got, err := c.until(ctx, [32]byte(a.id), pb.Agent_STATE_SERVING)
		if err == nil && aliveClones(got) == 3 {
			return
		}
		if time.Now().After(end) {
			t.Fatal("three serving clones:", got.GetClones(), err)
		}
	}
}

func recHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func recTrace(request string) string { t := observe.TraceOf(request); return hex.EncodeToString(t[:]) }

var recExchange = regexp.MustCompile(`^[0-9a-f]{32}$`)

// recChain follows a request that ran out of time from the node's record of
// the control call to each clone it tried, and in that clone's own folder
// to the clone's answer and its worker run. It returns how many tries
// ended at the watchdog, all the way down.
func recChain(t *testing.T, dir string, root recStep) int {
	t.Helper()
	if root.Trace != recTrace(root.Request) || root.Parent != "" || root.took() < 13*time.Second || root.took() > 16500*time.Millisecond {
		t.Errorf("the control call's record: %s", root)
	}
	t.Logf("node: %s", root)
	tries := recFind(recSteps(dir), func(s recStep) bool { return s.Name == "clone.query" && s.Trace == root.Trace })
	if len(tries) < 2 {
		t.Fatalf("%d clones tried under the request's trace, want at least 2", len(tries))
	}
	watchdog := 0
	for _, try := range tries {
		t.Logf("  node: %s", try)
		slot := try.Numbers["slot"]
		if try.Parent != root.Span || try.Request != root.Request || filepath.Dir(try.dir) != dir || slot < 1 || slot > 3 ||
			!recExchange.MatchString(try.Words["exchange"]) || try.LinkTrace != try.Words["exchange"] || len(try.LinkSpan) != 16 {
			t.Errorf("a try of one clone: %s", try)
			continue
		}
		// The clone's record of the same exchange is in its own folder.
		var answer recStep
		for end := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			found := recFind(recSteps(dir), func(s recStep) bool {
				return s.Name == "clone.answer" && s.Trace == try.LinkTrace && s.Span == try.LinkSpan
			})
			if len(found) == 1 {
				answer = found[0]
				break
			}
			if time.Now().After(end) {
				break
			}
		}
		if answer.Name == "" {
			if try.Outcome == "refused" {
				t.Errorf("no clone kept a record of exchange %s", try.Words["exchange"])
			} else {
				t.Logf("    no clone record of exchange %s, which was %s", try.Words["exchange"], try.Outcome)
			}
			continue
		}
		t.Logf("    clone: %s", answer)
		if filepath.Base(filepath.Dir(answer.dir)) != fmt.Sprintf("primary-%d", slot) || answer.Request != try.Words["exchange"] || answer.Parent != "" {
			t.Errorf("the clone's record of exchange %s is in %s: %s", try.Words["exchange"], answer.dir, answer)
		}
		runs := recFind(recSteps(dir), func(s recStep) bool {
			return s.Name == "worker.run" && s.Trace == answer.Trace && s.Parent == answer.Span
		})
		for _, run := range runs {
			t.Logf("    clone: %s", run)
		}
		if try.Outcome != "refused" || answer.Outcome != "watchdog" {
			continue
		}
		if len(runs) != 1 || runs[0].Outcome != "watchdog" || runs[0].Numbers["wall_ms"] != 1000 || !word(runs[0].Words["worker_request"]) ||
			runs[0].Request != answer.Request || answer.took() < 5500*time.Millisecond || answer.took() > 8*time.Second {
			t.Errorf("exchange %s ended at the watchdog without the run to show for it", try.Words["exchange"])
			continue
		}
		watchdog++
	}
	return watchdog
}

var recWord = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

func word(s string) bool { return recWord.MatchString(s) }

// A request that runs out of time is followed by its IDs through the
// command line, the node, each clone it tried and that clone's worker, on
// one node with three clones of a tested build. A node started with
// --trace keeps every step, and its clones do too, and it serves the counts
// at a loopback address. Nothing that was asked or answered, no key and no
// folder name reaches the records, the counts, the node's output or the
// doctor's report. Only the owner's two signatures are made here, with a
// throwaway key.
func TestRecordsFollowARequest(t *testing.T) {
	daemon, build, cli := os.Getenv("BUNKER_TEST_DAEMON"), os.Getenv("BUNKER_TEST_BUILD"), os.Getenv("BUNKER_TEST_CLI")
	if os.Getenv("BUNKER_TEST_RECORDS") != "1" || daemon == "" || build == "" || cli == "" {
		t.Skip("requires opt-in, a node linked for its worker, the command line program beside it and a tested build")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	base, err := os.MkdirTemp("/private/tmp", "bk-rec-")
	if err != nil || os.Chmod(base, 0o700) != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if out, err := exec.Command("cp", "-Rp", build, filepath.Join(base, "build")).CombinedOutput(); err != nil {
		t.Fatal("copy the build", err, string(out))
	}
	build = filepath.Join(base, "build")
	node := &recNode{t: t, ctx: ctx, daemon: daemon, testDaemon: &testDaemon{name: "the node", dir: filepath.Join(base, "node")}}
	t.Cleanup(func() { node.stop() })
	c := agentControl{node.dir}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	secret := "SYNTHETIC-SECRET-" + recHex(12)
	// What the command line program printed for the asks that failed.
	var printed [][]byte
	bunker := func(args ...string) (stdout, stderr []byte, code int) {
		t.Helper()
		cmd := exec.CommandContext(ctx, cli, append([]string{"--node", node.dir}, args...)...)
		cmd.Env, cmd.Dir = []string{}, "/"
		var out, errs bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errs
		err := cmd.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return out.Bytes(), errs.Bytes(), code
	}
	// stalled makes one request run out of time while every worker is
	// stopped, and returns the node's record of that control call. The
	// command line says that time ran out or, when the last clone's
	// exchange ends at the very deadline, that no clone could take it.
	// Either way it names the request, and the node kept it under that
	// name with the matching code.
	clean, busy := 0, 0
	var timedOut []recStep
	stalled := func(how string, ask func() (id, said string, ok bool)) recStep {
		t.Helper()
		// A clone's traffic allowance is counted over one second. Start with
		// every clone's allowance whole, so that each one takes the request.
		time.Sleep(2 * time.Second)
		from := time.Now()
		release := recStall(t, node.cmd.Process.Pid)
		began := time.Now()
		id, said, ok := ask()
		took := time.Since(began)
		stopped := release()
		t.Logf("%s: %q after %s; stopped and let go: %s", how, said, took.Round(time.Millisecond), strings.Join(stopped, ", "))
		deadline := said == context.DeadlineExceeded.Error()
		if len(stopped) == 0 || took < 13*time.Second || took > 20*time.Second || !deadline && !strings.HasPrefix(said, "no clone") {
			t.Errorf("%s did not run out of time", how)
			ok = false
		}
		var roots []recStep
		for end := time.Now().Add(5 * time.Second); len(roots) == 0 && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			roots = recFind(recSteps(node.dir), func(s recStep) bool {
				return s.Name == "control.QueryAgent" && s.Outcome != "ok" && s.End.After(from)
			})
		}
		if !ok || len(roots) != 1 {
			time.Sleep(8 * time.Second)
			for _, s := range recSteps(node.dir) {
				if s.End.After(from) {
					t.Logf("  %s", s)
				}
			}
			t.FailNow()
		}
		root := roots[0]
		want := "DeadlineExceeded"
		if !deadline {
			want = "ResourceExhausted"
			busy++
			t.Logf("%s: the last clone's exchange ended at the deadline and the call as busy", how)
		}
		if root.Outcome != want {
			t.Errorf("%s: the command line said %q, and the node kept the call as %s", how, said, root.Outcome)
		}
		switch {
		case id == "":
			t.Errorf("%s printed no request ID; the node kept the call as request %s", how, root.Request)
		case id != root.Request:
			t.Errorf("%s names request %s, and the node kept the call as request %s", how, id, root.Request)
		case deadline && root.Outcome == want:
			clean++
		}
		timedOut = append(timedOut, root)
		return root
	}
	works := func(when string, a recAgent, input []byte) (string, *pb.AgentAnswer, time.Duration) {
		t.Helper()
		request := rand.Text()
		began := time.Now()
		answer, err := recAsk(ctx, node.dir, a, request, input)
		took := time.Since(began)
		if err != nil || (bytes.Equal(input, []byte("xyz")) && buildHex(sha256.Sum256(answer.Reply)) != a.expected) {
			t.Fatal(when, "the agent's answer:", answer, err)
		}
		return request, answer, took
	}

	// 1. A node started without --trace keeps only the steps that failed
	// or were slow, and nothing of an ask that worked.
	node.start("--agents")
	a := recDeploy(t, ctx, c, build, key)
	t.Logf("deployed in %s", a.took.Round(time.Second))
	request, answer, took := works("default node", a, []byte("xyz"))
	time.Sleep(time.Second)
	kept := recSteps(node.dir)
	for _, s := range kept {
		if s.Request == request || s.Trace == recTrace(request) || (s.Outcome == "ok" && s.took() < observe.Slow) {
			t.Errorf("a step that worked was kept: %s", s)
		}
	}
	if recFind(kept, func(s recStep) bool { return s.Name == "control.QueryAgent" }) != nil {
		t.Error("the ask that worked left a record")
	}
	t.Logf("default node: clone %d answered in %s; %d steps kept, all of them failed or slow", answer.Slot, took.Round(time.Millisecond), len(kept))

	// 2. Every worker stalls. Each clone's watchdog ends its run after about
	// 6 s, the node tries the next clone, and the call runs out of time.
	root := stalled("the command line's own call", func() (string, string, bool) {
		_, err := c.query(ctx, a.id, a.release, a.route, []byte(secret))
		printed = append(printed, []byte(fmt.Sprint(err)))
		var asked requestError
		if !errors.As(err, &asked) {
			return "", fmt.Sprint(err), true
		}
		return asked.id, asked.error.Error(), true
	})
	if !strings.Contains(node.said(), `"msg":"control.QueryAgent"`) || !strings.Contains(node.said(), `"request_id":"`+root.Request+`"`) {
		t.Error("the node's log has no line for the call that ran out of time")
	}
	if n := recChain(t, node.dir, root); n == 0 {
		t.Error("no clone's watchdog record was found from the node's records")
	} else {
		t.Logf("%d clones ended the request at their watchdog, each found from the node's record by its link", n)
	}
	recServing(t, ctx, c, a)
	_, answer, took = works("after the stall", a, []byte("xyz"))
	t.Logf("the workers let go: clone %d answered in %s, three clones serving", answer.Slot, took.Round(time.Millisecond))

	// 3. With --trace every step is kept, here and in the clones, and the
	// counts are served at a loopback address.
	node.stop()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	metricsAt := l.Addr().String()
	_ = l.Close()
	node.start("--agents", "--trace", "--metrics", metricsAt)
	recServing(t, ctx, c, a)
	clones := recClones(node.cmd.Process.Pid)
	if len(clones) != 3 {
		t.Fatalf("%d clone processes", len(clones))
	}
	var pids []string
	for _, p := range clones {
		pids = append(pids, fmt.Sprint(p.pid))
	}
	if out, err := exec.Command("ps", "-o", "command=", "-p", strings.Join(pids, ",")).Output(); err != nil ||
		strings.Count(string(out), "--wasm-managed") != 3 || strings.Count(string(out), " --trace") != 3 {
		t.Fatalf("the clones were not started with --trace: %v", err)
	}
	request, _, _ = works("with --trace", a, []byte("xyz"))
	var chain []recStep
	for end := time.Now().Add(5 * time.Second); len(chain) < 4 && time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		chain = nil
		steps := recSteps(node.dir)
		roots := recFind(steps, func(s recStep) bool { return s.Name == "control.QueryAgent" && s.Request == request })
		if len(roots) != 1 {
			continue
		}
		tries := recFind(steps, func(s recStep) bool { return s.Name == "clone.query" && s.Parent == roots[0].Span })
		if len(tries) != 1 {
			continue
		}
		answers := recFind(steps, func(s recStep) bool {
			return s.Name == "clone.answer" && s.Trace == tries[0].LinkTrace && s.Span == tries[0].LinkSpan
		})
		if len(answers) != 1 {
			continue
		}
		runs := recFind(steps, func(s recStep) bool {
			return s.Name == "worker.run" && s.Parent == answers[0].Span && s.Trace == answers[0].Trace
		})
		chain = append([]recStep{roots[0], tries[0], answers[0]}, runs...)
	}
	if len(chain) != 4 || chain[0].Trace != recTrace(request) || chain[1].Trace != chain[0].Trace || chain[3].Numbers["wall_ms"] != 1000 {
		t.Fatalf("the steps of an ask that worked: %v", chain)
	}
	for _, s := range chain {
		if s.Outcome != "ok" {
			t.Errorf("a step of an ask that worked: %s", s)
		}
		t.Logf("  %s", s)
	}
	_, answer, _ = works("asking a secret", a, []byte(secret))
	reply := answer.Reply
	var healthy []time.Duration
	for range 5 {
		_, _, took := works("asked again", a, []byte("xyz"))
		healthy = append(healthy, took)
	}
	t.Logf("five asks with --trace took %v", healthy)
	res, err := http.Get("http://" + metricsAt + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	metrics, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != 200 || !regexp.MustCompile(`(?m)^bunker_steps_total\{step="control\.QueryAgent",outcome="ok"\} [1-9][0-9]*$`).Match(metrics) {
		t.Fatalf("GET /metrics: %d\n%s", res.StatusCode, metrics)
	}
	for _, g := range []string{"bunker_jobs_active", "bunker_memory_reserved_bytes", "bunker_peers_connected", "bunker_records_dropped_total"} {
		if !regexp.MustCompile(`(?m)^# TYPE ` + g + ` (gauge|counter)\n` + g + ` [0-9.e+]+$`).Match(metrics) {
			t.Errorf("no %s in the counts", g)
		}
	}
	t.Logf("GET /metrics: %d bytes, %d lines", len(metrics), bytes.Count(metrics, []byte("\n")))

	// The command line program prints the request ID as JSON.
	root = stalled("bunker ask --json", func() (string, string, bool) {
		_, errs, code := bunker("ask", "shift", secret, "--json")
		printed = append(printed, errs)
		var said map[string]string
		if code != 1 || json.Unmarshal(errs, &said) != nil || len(said) > 2 {
			t.Errorf("exit %d: %s", code, errs)
			return "", "", false
		}
		return said["request_id"], said["error"], true
	})
	recChain(t, node.dir, root)
	recServing(t, ctx, c, a)

	// 4. Started again without --trace, the clones are too. The request ID
	// is the second line that the program prints.
	node.stop()
	node.start("--agents")
	recServing(t, ctx, c, a)
	clones = recClones(node.cmd.Process.Pid)
	pids = nil
	for _, p := range clones {
		pids = append(pids, fmt.Sprint(p.pid))
	}
	if out, err := exec.Command("ps", "-o", "command=", "-p", strings.Join(pids, ",")).Output(); err != nil || bytes.Contains(out, []byte("--trace")) {
		t.Fatal("a clone keeps every step for a node that does not", err)
	}
	works("restarted", a, []byte("xyz"))
	root = stalled("bunker ask", func() (string, string, bool) {
		_, errs, code := bunker("ask", "shift", secret)
		printed = append(printed, errs)
		lines := strings.Split(strings.TrimSpace(string(errs)), "\n")
		if code != 1 || len(lines) > 2 {
			t.Errorf("exit %d: %s", code, errs)
			return "", "", false
		}
		if len(lines) == 1 {
			return "", lines[0], true
		}
		id, named := strings.CutPrefix(lines[1], "Request ID: ")
		if !named {
			t.Errorf("the second line: %q", lines[1])
		}
		return id, lines[0], true
	})
	recChain(t, node.dir, root)
	if clean == 0 {
		t.Error("no request ran out of time at both ends under one request ID")
	}
	t.Logf("of three requests that ran out of time, %d ended as busy at the deadline", busy)
	recServing(t, ctx, c, a)
	works("after the third stall", a, []byte("xyz"))

	// 5. The doctor's report: a new private file with the records of the
	// requests that ran out of time, and none of the lines that a recorder
	// could not have written.
	cloneLogs := filepath.Join(node.dir, "agents", hex.EncodeToString(a.id[:8]), "primary-1", "logs")
	lines := observe.Stored(cloneLogs)
	if len(lines) == 0 {
		t.Fatal("clone 1 kept no record")
	}
	marker := "SYNTHETIC-HOSTILE-" + recHex(8)
	extra := bytes.Replace(bytes.TrimSpace(lines[0]), []byte(`{"resourceSpans"`), []byte(`{"note":"`+marker+`","resourceSpans"`), 1)
	folder := bytes.Replace(bytes.TrimSpace(lines[0]), []byte(`"stringValue":"bunker-clone"`), []byte(`"stringValue":"`+node.dir+`"`), 1)
	long := []byte(`{"resourceSpans":[],"note":"` + marker + strings.Repeat("x", 20000) + `"}`)
	if bytes.Equal(extra, bytes.TrimSpace(lines[0])) || bytes.Equal(folder, bytes.TrimSpace(lines[0])) {
		t.Fatal("the hostile lines were not made")
	}
	planted := slices.Concat(extra, []byte("\n"), folder, []byte("\n"), long, []byte("\n"))
	f, err := os.OpenFile(filepath.Join(cloneLogs, "steps.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Write(planted)
	if e := f.Close(); err != nil || e != nil {
		t.Fatal(err, e)
	}
	file := filepath.Join(base, "report.json")
	if _, errs, code := bunker("doctor", "--export", file); code != 0 {
		t.Fatalf("doctor --export: exit %d %s", code, errs)
	}
	report, err := os.ReadFile(file)
	info, statErr := os.Stat(file)
	if err != nil || statErr != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("the report:", err, statErr, info.Mode())
	}
	var r struct {
		Checks  []json.RawMessage `json:"checks"`
		Records []json.RawMessage `json:"records"`
		LeftOut int               `json:"records_left_out"`
	}
	if err := json.Unmarshal(report, &r); err != nil || len(r.Checks) == 0 {
		t.Fatal("the report:", err)
	}
	found := map[string]int{}
	spans := map[string]bool{}
	for _, line := range r.Records {
		var compact bytes.Buffer
		if json.Compact(&compact, line) != nil {
			t.Fatal("a record that is not JSON")
		}
		s, ok := observe.Read(compact.Bytes())
		if !ok {
			t.Fatalf("the report holds a record that Read refuses: %s", line)
		}
		found[s.Name+" "+s.Outcome]++
		spans[s.Trace+"/"+s.Span] = true
	}
	for _, root := range timedOut {
		if !spans[root.Trace+"/"+root.Span] {
			t.Errorf("the report does not hold the call that ran out of time: %s", root)
		}
	}
	if len(timedOut) != 3 || found["clone.answer watchdog"] < 3 || found["worker.run watchdog"] < 3 {
		t.Errorf("the report does not hold the three requests that ran out of time: %v", found)
	}
	if bytes.Contains(report, []byte(marker)) || bytes.Contains(report, []byte(node.dir)) {
		t.Error("the report holds a line that a recorder could not have written")
	}
	if _, errs, code := bunker("doctor", "--export", file); code == 0 || !bytes.Contains(errs, []byte("already there")) {
		t.Errorf("a second export over the first: exit %d %s", code, errs)
	}
	if again, _ := os.ReadFile(file); !bytes.Equal(again, report) {
		t.Error("the first report was changed")
	}
	t.Logf("doctor --export: %d bytes, mode %v, %d records (%d left out for size), %d checks; by step and outcome: %v",
		len(report), info.Mode().Perm(), len(r.Records), r.LeftOut, len(r.Checks), found)
	node.stop()

	// 6. No secret of this setup is in anything that this feature writes.
	secrets := map[string][]byte{
		"the question": []byte(secret), "the answer": reply, "the owner's key": key.Seed(),
		"the signed release": a.signed, "its signature": a.signed[len(a.signed)-64:],
		"the signed activation": a.approval, "its signature too": a.approval[len(a.approval)-64:],
		"the profile folder": []byte(node.dir), "the test folder": []byte(base),
	}
	short := map[string]string{}
	if home, err := os.UserHomeDir(); err == nil {
		secrets["the home folder"] = []byte(home)
		short["the home folder's name"] = filepath.Base(home)
	}
	if u, err := user.Current(); err == nil {
		short["the user name"] = u.Username
	}
	keys := 0
	_ = filepath.WalkDir(node.dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && (strings.HasSuffix(d.Name(), ".key") || d.Name() == "seed") {
			if b, err := os.ReadFile(path); err == nil && len(b) >= 16 {
				secrets["the key in "+strings.TrimPrefix(path, node.dir)] = b
				keys++
			}
		}
		return nil
	})
	if keys < 5 {
		t.Fatalf("only %d key files found", keys)
	}
	for what, s := range short {
		if len(s) >= 4 {
			secrets[what] = []byte(s)
			delete(short, what)
		}
	}
	// The scan finds each kind of form it looks for.
	control := slices.Concat([]byte("a "), []byte(hex.EncodeToString(key.Seed())), []byte(" b "),
		[]byte(base64.RawURLEncoding.EncodeToString(append([]byte{1}, a.approval...))), []byte(" c "), []byte(node.dir))
	for _, word := range short {
		control = append(control, " "+word+"."...)
		break
	}
	if found := recLeaks(secrets, short, map[string][]byte{"control": control}); len(found) < 3+min(len(short), 1) {
		t.Fatalf("the scan missed planted secrets: %v", found)
	}
	texts := map[string][]byte{"the counts": metrics, "the report": report}
	for i, p := range printed {
		texts[fmt.Sprintf("what the command line printed (%d)", i)] = p
	}
	stored := 0
	_ = filepath.WalkDir(node.dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && filepath.Base(filepath.Dir(path)) == "logs" && strings.HasPrefix(d.Name(), "steps") {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			// The hostile lines were planted by this test.
			b = bytes.ReplaceAll(b, planted, nil)
			texts[strings.TrimPrefix(path, node.dir)] = b
			stored++
		}
		return nil
	})
	var stepLines, otherLines []byte
	var others []string
	for _, line := range strings.SplitAfter(node.said(), "\n") {
		var entry struct{ Msg, Trace string }
		if json.Unmarshal([]byte(line), &entry) == nil && entry.Trace != "" {
			stepLines = append(stepLines, line...)
		} else if line != "" {
			otherLines = append(otherLines, line...)
			others = append(others, entry.Msg)
		}
	}
	t.Logf("the node's other output, by message: %q", others)
	texts["the node's log lines for steps"] = stepLines
	if leaks := recLeaks(secrets, short, texts); len(leaks) > 0 {
		t.Errorf("secrets in what this feature writes:\n%s", strings.Join(leaks, "\n"))
	}
	if leaks := recLeaks(secrets, short, map[string][]byte{"the node's other output": otherLines}); len(leaks) > 0 {
		t.Errorf("secrets in the node's other output, which was there before:\n%s", strings.Join(leaks, "\n"))
	}
	t.Logf("scanned %d stored files, the counts, the report, %d bytes of the node's log lines for steps, %d bytes of its other output and %d texts printed by the command line for %d secrets (%d keys) and %d short names: none found",
		stored, len(stepLines), len(otherLines), len(printed), len(secrets), keys, len(short))
	if keep := os.Getenv("BUNKER_TEST_KEEP"); keep != "" {
		_ = os.WriteFile(filepath.Join(keep, "metrics.txt"), metrics, 0o600)
		raw, _ := os.ReadFile(filepath.Join(node.dir, "logs", "steps.jsonl"))
		_ = os.WriteFile(filepath.Join(keep, "steps.jsonl"), raw, 0o600)
		raw, _ = os.ReadFile(filepath.Join(cloneLogs, "steps.jsonl"))
		_ = os.WriteFile(filepath.Join(keep, "clone-steps.jsonl"), bytes.ReplaceAll(raw, planted, nil), 0o600)
	}
}

// Records that cannot be kept, and counts that cannot be served, never stop
// a node or slow its work: a logs folder that is a file, a FIFO nobody reads
// in place of the record file, and a metrics port that is taken. An address
// for the counts that other computers could reach is refused at the start.
func TestRecordsNeverHoldUpANode(t *testing.T) {
	daemon, build := os.Getenv("BUNKER_TEST_DAEMON"), os.Getenv("BUNKER_TEST_BUILD")
	if os.Getenv("BUNKER_TEST_RECORDS") != "1" || daemon == "" || build == "" {
		t.Skip("requires opt-in, a node linked for its worker and a tested build")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	base, err := os.MkdirTemp("/private/tmp", "bk-rec-")
	if err != nil || os.Chmod(base, 0o700) != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if out, err := exec.Command("cp", "-Rp", build, filepath.Join(base, "build")).CombinedOutput(); err != nil {
		t.Fatal("copy the build", err, string(out))
	}
	build = filepath.Join(base, "build")
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}

	// An address that other computers could reach is refused at the start.
	open := exec.CommandContext(ctx, daemon, "run", "--profile", filepath.Join(base, "open"), "--agents", "--metrics", "0.0.0.0:9000")
	open.Env, open.Dir = []string{}, "/"
	began := time.Now()
	out, err := open.CombinedOutput()
	if err == nil || time.Since(began) > 10*time.Second || !bytes.Contains(out, []byte(`"reason":"invalid_command"`)) {
		t.Fatalf("--metrics 0.0.0.0:9000: %v after %s: %s", err, time.Since(began), out)
	}
	if _, err := os.Stat(filepath.Join(base, "open")); err == nil {
		t.Error("the refused node made a profile")
	}
	t.Logf("--metrics 0.0.0.0:9000: refused in %s", time.Since(began).Round(time.Millisecond))

	type result struct {
		deploy, stop time.Duration
		asks         []time.Duration
		dropped      string
		said         string
	}
	run := func(name string, broken func(dir string), metrics string, served bool) result {
		t.Helper()
		n := &recNode{t: t, ctx: ctx, daemon: daemon, testDaemon: &testDaemon{name: name, dir: filepath.Join(base, strings.ReplaceAll(name, " ", "-"))}}
		t.Cleanup(func() { n.stop() })
		if broken != nil {
			n.start("--agents")
			n.stop()
			broken(n.dir)
		}
		n.start("--agents", "--trace", "--metrics", metrics)
		c := agentControl{n.dir}
		a := recDeploy(t, ctx, c, build, key)
		r := result{deploy: a.took}
		for range 5 {
			began := time.Now()
			answer, err := recAsk(ctx, n.dir, a, rand.Text(), []byte("xyz"))
			if err != nil || buildHex(sha256.Sum256(answer.Reply)) != a.expected {
				t.Fatal(name, "the agent's answer:", answer, err)
			}
			r.asks = append(r.asks, time.Since(began))
		}
		if served {
			res, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + metrics + "/metrics")
			if err != nil {
				t.Fatal(name, "GET /metrics:", err)
			}
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if m := regexp.MustCompile(`(?m)^bunker_records_dropped_total (\d+)$`).FindSubmatch(body); m != nil {
				r.dropped = string(m[1])
			}
		}
		r.stop, r.said = n.stop(), n.said()
		t.Logf("%s: deployed in %s, five asks took %v, %s records dropped, stopped in %s", name, r.deploy.Round(time.Second), r.asks, r.dropped, r.stop.Round(time.Millisecond))
		return r
	}
	median := func(d []time.Duration) time.Duration { d = slices.Clone(d); slices.Sort(d); return d[len(d)/2] }

	// A port that is taken leaves the node without counts, and nothing else.
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	healthy := run("healthy node", nil, taken.Addr().String(), false)
	if !strings.Contains(healthy.said, `"msg":"metrics are off"`) {
		t.Error("the node did not say that its counts are off")
	}

	logsFile := run("node whose logs folder is a file", func(dir string) {
		if err := os.RemoveAll(filepath.Join(dir, "logs")); err != nil || os.WriteFile(filepath.Join(dir, "logs"), []byte("not a folder\n"), 0o600) != nil {
			t.Fatal(err)
		}
	}, free(), true)
	if info, err := os.Lstat(filepath.Join(base, "node-whose-logs-folder-is-a-file", "logs")); err != nil || !info.Mode().IsRegular() {
		t.Error("the logs file was replaced", err)
	}
	if logsFile.dropped == "" || logsFile.dropped == "0" {
		t.Errorf("no record counted as dropped: %q", logsFile.dropped)
	}

	var fifo string
	fifoRun := run("node whose record file is a FIFO", func(dir string) {
		fifo = filepath.Join(dir, "logs", "steps.jsonl")
		if err := os.MkdirAll(filepath.Dir(fifo), 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(fifo)
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Fatal(err)
		}
	}, free(), true)
	if info, err := os.Lstat(fifo); err != nil || info.Mode()&fs.ModeNamedPipe == 0 {
		t.Error("the FIFO was replaced", err)
	}
	if fifoRun.dropped == "" || fifoRun.dropped == "0" {
		t.Errorf("nothing was stored, and %q records are counted as dropped", fifoRun.dropped)
	}

	for name, r := range map[string]result{"logs folder is a file": logsFile, "record file is a FIFO": fifoRun} {
		if median(r.asks) > 2*median(healthy.asks)+250*time.Millisecond || r.deploy > 2*healthy.deploy+30*time.Second {
			t.Errorf("%s: asks took %s (healthy %s), deploy %s (healthy %s)", name, median(r.asks), median(healthy.asks), r.deploy, healthy.deploy)
		}
	}
	t.Logf("median ask: healthy %s, logs folder a file %s, record file a FIFO %s",
		median(healthy.asks).Round(time.Millisecond), median(logsFile.asks).Round(time.Millisecond), median(fifoRun.asks).Round(time.Millisecond))
}
