//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/records"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

// nodeLog keeps what a node wrote, for the one reason a test looks for.
type nodeLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *nodeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *nodeLog) tail() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.b.Bytes()[max(0, l.b.Len()-1500):])
}

func (l *nodeLog) has(text string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Contains(l.b.Bytes(), []byte(text))
}

// The daemon's agent mode on Linux, through its control socket. A real node
// program with its pinned worker beside it runs three clones of one tested
// build under the Linux launcher, and brings them back after a restart.
// Only the owner's two signatures are made here, with a throwaway key,
// where a Mac asks the owner signer. A copy of the same node that the
// system denies its sandbox hosts nothing. With BUNKER_TEST_UNDELEGATED=1
// the test is started outside a delegated service, and the node itself
// has to host nothing there.
func TestNativeLinuxAgents(t *testing.T) {
	daemon, build := os.Getenv("BUNKER_TEST_DAEMON"), os.Getenv("BUNKER_TEST_BUILD")
	// BUNKER_TEST_PROFILE names the folder of a node that already runs, such
	// as a server's service. The test then deploys to that node and leaves it.
	installed := os.Getenv("BUNKER_TEST_PROFILE")
	if installed != "" {
		daemon = "the node of " + installed
	}
	if os.Getenv("BUNKER_NATIVE_LINUX") != "1" || daemon == "" || build == "" {
		t.Skip("requires opt-in native Linux service, a node linked for its worker and a tested build")
	}
	// BUNKER_TEST_RUN_SECONDS makes it one long run instead, watched to its end.
	long, _ := strconv.ParseUint(os.Getenv("BUNKER_TEST_RUN_SECONDS"), 10, 32)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second+time.Duration(long)*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "bk-agents-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	c := agentControl{filepath.Join(dir, "node")}
	if installed != "" {
		c = agentControl{installed}
	}

	var node *exec.Cmd
	said := &nodeLog{}
	start := func() {
		t.Helper()
		node = exec.Command(daemon, "run", "--profile", c.dir, "--agents")
		node.Env, node.Dir = []string{}, "/"
		node.Stdout, node.Stderr = said, said
		if err := node.Start(); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(15 * time.Second); !nodeAnswers(ctx, c); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the node did not answer")
			}
		}
	}
	stop := func() {
		t.Helper()
		if node == nil {
			return
		}
		_ = node.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- node.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Error("the node did not stop cleanly:", err)
			}
		case <-time.After(20 * time.Second):
			_ = node.Process.Kill()
			t.Error("the node did not stop")
		}
		node = nil
	}
	t.Cleanup(stop)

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
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	d := agentDeployment{request: rand.Text(), name: "shift", build: build, component: sha256.Sum256(data), receipt: sha256.Sum256(raw),
		owner: [32]byte(public), input: input, size: len(data)}
	enroll := func() (id, release, signed []byte) {
		t.Helper()
		terms, err := c.deploymentTerms(ctx, &pb.DeploymentTermsRequest{Scope: "deploy", Minutes: 10})
		if err != nil {
			t.Fatal("deployment terms:", err)
		}
		d.seconds, d.memory = terms.Seconds, terms.MemoryBytes
		if long != 0 {
			d.seconds = uint32(long) // exercise renewal at exact, possibly fractional-minute boundaries
		}
		draft, err := c.prepare(ctx, d)
		if err != nil {
			t.Fatal("prepare:", err)
		}
		id, release = draft.Agent.Id, draft.Agent.Release
		if signed, err = records.Seal(key, draft.ReleasePayload); err != nil {
			t.Fatal(err)
		}
		if _, err := c.enroll(ctx, id, release, signed); err != nil {
			t.Fatal("enroll:", err)
		}
		return id, release, signed
	}
	// A node that cannot isolate a worker takes the release and hosts nothing.
	hostsNothing := func(why string) {
		t.Helper()
		start()
		id, release, _ := enroll()
		for end := time.Now().Add(30 * time.Second); !said.has(`"reason":"sandbox_unavailable"`); time.Sleep(200 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: the node gave no reason for hosting nothing. It wrote: %s", why, said.tail())
			}
		}
		a, err := c.get(ctx, [32]byte(id))
		if err != nil || aliveClones(a) != 0 || a.State == pb.Agent_STATE_READY || a.State == pb.Agent_STATE_SERVING {
			t.Fatal(why, "the node hosted a clone:", a, err)
		}
		if _, err := c.prove(ctx, id, release); err == nil {
			t.Fatal(why, "the node proved clones ready")
		}
		t.Logf("%s: no clone started, state %s, reason sandbox_unavailable", why, agentStateName(a.State))
	}
	if os.Getenv("BUNKER_TEST_UNDELEGATED") == "1" {
		hostsNothing("outside a service with a control group to divide")
		return
	}
	if installed == "" {
		start()
	}
	id, release, signed := enroll()
	if _, err := c.until(ctx, [32]byte(id), pb.Agent_STATE_READY); err != nil {
		t.Fatal("ready:", err)
	}
	proof, err := c.prove(ctx, id, release)
	if err != nil {
		t.Fatal("prove:", err)
	}
	// An activation signed before the clones proved themselves ready is
	// what the signer refuses. The daemon must refuse a wrong one too.
	if _, err := c.activate(ctx, id, release, signed); err == nil {
		t.Fatal("took the release approval as an activation")
	}
	r, err := wasmapp.VerifyRelease(signed, d.owner, [32]byte(release), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := r.Activation(time.Now())
	if err != nil || !bytes.Equal(proof.Activation, sum(payload)) {
		t.Fatal("the proof names another activation", err)
	}
	approval, err := records.Seal(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.activate(ctx, id, release, approval); err != nil {
		t.Fatal("activate:", err)
	}
	ask := func(when string) {
		t.Helper()
		a, err := c.until(ctx, [32]byte(id), pb.Agent_STATE_SERVING)
		if err != nil || len(a.Clones) != 3 || aliveClones(a) != 3 {
			t.Fatal(when, "three serving clones:", a.GetClones(), err)
		}
		answer, err := c.query(ctx, id, release, receipt.Route, input)
		if err != nil || buildHex(sha256.Sum256(answer.Reply)) != receipt.Expected {
			t.Fatal(when, "the agent's answer:", answer, err)
		}
		t.Logf("%s: three clones serving, replied %q", when, answer.Reply)
	}
	ask("deployed")
	if installed != "" {
		return
	}
	if long != 0 {
		watchRun(ctx, t, c, [32]byte(id), long, func() { ask("on the way") })
		if _, err := c.query(ctx, id, release, receipt.Route, input); err == nil {
			t.Fatal("the agent answered after its run")
		}
		if left, _ := exec.Command("pgrep", "-f", c.dir).Output(); len(bytes.Fields(left)) != 1 {
			t.Fatalf("processes of the node after the run: %s", left)
		}
		return
	}

	// The agents that ran here come back with the node.
	stop()
	if nodeAnswers(ctx, c) || api.Reachable(c.dir) {
		t.Fatal("the node still answers")
	}
	start()
	ask("after a restart")
	stop()
	if said.has("sandbox_unavailable") {
		t.Fatal("the node reported a missing sandbox while it hosted")
	}

	// The same node and worker at a path that the system's AppArmor profile
	// does not name are denied the launcher's namespaces.
	if restricted, _ := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns"); string(bytes.TrimSpace(restricted)) != "1" {
		t.Log("this Linux does not restrict user namespaces, so no denied copy to try")
		return
	}
	denied := filepath.Join(dir, "denied")
	if err := os.Mkdir(denied, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"bunkerd": 0o700, "bunker-worker": 0o500} {
		image, err := os.ReadFile(filepath.Join(filepath.Dir(daemon), name))
		if err != nil || os.WriteFile(filepath.Join(denied, name), image, mode) != nil {
			t.Fatal("copy", name, err)
		}
	}
	daemon, c, d.request = filepath.Join(denied, "bunkerd"), agentControl{filepath.Join(dir, "node-denied")}, rand.Text()
	if report, err := exec.CommandContext(ctx, daemon, "sandbox").Output(); err != nil || !bytes.Contains(report, []byte(`"namespaces":false`)) {
		t.Fatalf("the copy was not denied its namespaces: %s %v", report, err)
	}
	hostsNothing("a copy at a path the AppArmor profile does not name")
}

// watchRun follows one run to its end. Nobody signs anything after the
// activation. Every clone stands on a lease of an hour at most that is
// renewed in time and never reaches past the run, and at the end the
// clones stop by themselves.
func watchRun(ctx context.Context, t *testing.T, c agentControl, id [32]byte, seconds uint64, ask func()) {
	t.Helper()
	a, err := c.get(ctx, id)
	if err != nil || a.ExpiresUnix-a.CreatedUnix != seconds {
		t.Fatal("the run's length:", a, err)
	}
	end := time.Unix(int64(a.ExpiresUnix), 0)
	var held, renewed [3]uint64
	for n := 0; time.Until(end) > 90*time.Second; n++ {
		a, err := c.until(ctx, id, pb.Agent_STATE_SERVING)
		if err != nil || aliveClones(a) != 3 {
			t.Fatal(time.Until(end).Round(time.Second), "before the end, three serving clones:", a.GetClones(), err)
		}
		now := uint64(time.Now().Unix())
		for i, clone := range a.Clones {
			lease := clone.LeaseUnix
			if lease <= now || lease > now+3605 || lease > a.ExpiresUnix || lease < held[i] {
				t.Fatalf("clone %d holds a lease until %d s from now, %d s before the end", i+1, int64(lease)-int64(now), a.ExpiresUnix-lease)
			}
			if held[i] != 0 && lease > held[i] {
				renewed[i]++
				t.Logf("%s before the end: clone %d renewed its lease, now until %s before the end", time.Until(end).Round(time.Minute), i+1, end.Sub(time.Unix(int64(lease), 0)).Round(time.Second))
			}
			held[i] = lease
		}
		if n%10 == 9 {
			ask()
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Minute):
		}
	}
	for i := range held {
		if want := (seconds - 1) / 1800; renewed[i] != want-1 || held[i] != a.ExpiresUnix {
			t.Fatalf("clone %d renewed %d times, last lease %d s before the end", i+1, renewed[i], a.ExpiresUnix-held[i])
		}
	}
	time.Sleep(time.Until(end) + 15*time.Second)
	a, err = c.get(ctx, id)
	if err != nil || a.State != pb.Agent_STATE_EXPIRED || aliveClones(a) != 0 {
		t.Fatal("after the end:", a, err)
	}
	for _, clone := range a.Clones {
		if clone.LeaseUnix != 0 || clone.State != pb.Clone_STATE_STOPPED {
			t.Fatal("a clone after the end:", clone)
		}
	}
	t.Logf("a run of %s: each clone renewed %d times, the last lease ended with the run, and the clones stopped at the end", time.Duration(seconds)*time.Second, renewed[0])
}

func sum(b []byte) []byte { d := sha256.Sum256(b); return d[:] }
