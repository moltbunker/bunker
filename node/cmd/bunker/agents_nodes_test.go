//go:build integration && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/discovery"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

type testDaemon struct {
	name, dir, ip, listen, key string
	args                       []string
	cmd                        *exec.Cmd
	mu                         sync.Mutex
	out                        bytes.Buffer
}

func (d *testDaemon) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.out.Write(p)
}

func (d *testDaemon) said() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.out.String()
}

func daemonControls(t *testing.T, ctx context.Context, daemon string) (start func(*testDaemon), stop func(*testDaemon, syscall.Signal), contact func(*testDaemon) string) {
	t.Helper()
	start = func(d *testDaemon) {
		t.Helper()
		d.cmd = exec.Command(daemon, append([]string{"run", "--profile", d.dir}, d.args...)...)
		d.cmd.Env, d.cmd.Dir = []string{}, "/"
		d.cmd.Stdout, d.cmd.Stderr = d, d
		if err := d.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(20 * time.Second); !nodeAnswers(ctx, agentControl{d.dir}); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s did not answer. It wrote: %s", d.name, d.said())
			}
		}
	}
	stop = func(d *testDaemon, sig syscall.Signal) {
		t.Helper()
		if d.cmd == nil {
			return
		}
		_ = d.cmd.Process.Signal(sig)
		done := make(chan struct{})
		go func() { _ = d.cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			_ = d.cmd.Process.Kill()
			t.Error(d.name, "did not stop")
		}
		d.cmd = nil
	}
	contact = func(d *testDaemon) string {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			for _, line := range strings.Split(d.said(), "\n") {
				var row struct{ Msg, Public_key string }
				if json.Unmarshal([]byte(line), &row) == nil && row.Msg == "contact" && len(row.Public_key) == 64 {
					return row.Public_key
				}
			}
		}
		t.Fatalf("%s did not print its key. It wrote: %s", d.name, d.said())
		return ""
	}
	return
}

// An agent whose clones run on four nodes, through real node programs with
// their pinned worker. Each node is a daemon of its own with its own folder,
// address and key. The deploying daemon runs no clone. With
// BUNKER_TEST_NODE_IPS the nodes listen on those addresses, one each, and
// BUNKER_TEST_NODE_DOWN and BUNKER_TEST_NODE_UP are commands that take a
// node's address away and bring it back. Each gets the address with /24
// as its last argument. Without them all four share 127.0.0.1. Only the owner's two signatures are made here, with a
// throwaway key.
func TestAgentOnFourNodes(t *testing.T) {
	daemon, build := os.Getenv("BUNKER_TEST_DAEMON"), os.Getenv("BUNKER_TEST_BUILD")
	if os.Getenv("BUNKER_TEST_NODES") != "1" || daemon == "" || build == "" {
		t.Skip("requires opt-in, a node linked for its worker and a tested build")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	tmp := ""
	if runtime.GOOS == "darwin" {
		tmp = "/private/tmp"
	}
	base, err := os.MkdirTemp(tmp, "bk-nodes-")
	if err != nil || os.Chmod(base, 0o700) != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	ips := strings.Split(os.Getenv("BUNKER_TEST_NODE_IPS"), ",")
	hook := func(name, ip string) {
		t.Helper()
		if command := os.Getenv(name); command != "" {
			if out, err := exec.Command("/bin/sh", "-c", command+" "+ip+"/24").CombinedOutput(); err != nil {
				t.Fatalf("%s %s: %v %s", name, ip, err, out)
			}
		}
	}

	start, stop, contact := daemonControls(t, ctx, daemon)
	clones := func(d *testDaemon) int {
		out, _ := exec.Command("pgrep", "-f", "wasm-managed --profile "+d.dir+"/").Output()
		return len(bytes.Fields(out))
	}

	// The deploying daemon makes its key on its first start.
	owner := &testDaemon{name: "the deploying daemon", dir: filepath.Join(base, "owner"), args: []string{"--agents", "--show-contact"}}
	start(owner)
	owner.key = contact(owner)
	stop(owner, syscall.SIGTERM)
	var nodes []*testDaemon
	list := discovery.Meeting{Network: "wasm", Generation: 1}
	for i := range 4 {
		ip := "127.0.0.1"
		if len(ips) == 4 {
			ip = ips[i]
		}
		n := &testDaemon{name: fmt.Sprintf("node %d", i+1), dir: filepath.Join(base, fmt.Sprintf("node%d", i+1)), ip: ip,
			listen: fmt.Sprintf("/ip4/%s/tcp/%d", ip, 42000+1000*i)}
		n.args = []string{"--agents", "--host-agents", "--network", "wasm", "--reach", "network", "--listen", n.listen, "--invite", owner.key, "--show-contact"}
		start(n)
		n.key = contact(n)
		raw, _ := hex.DecodeString(n.key)
		list.Points = append(list.Points, discovery.Point{Public: [32]byte(raw), Addrs: []string{n.listen}})
		nodes = append(nodes, n)
	}
	t.Cleanup(func() {
		for _, d := range append(nodes, owner) {
			stop(d, syscall.SIGTERM)
		}
	})
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	list.Issuer = [32]byte(issuer)
	body, err := list.NodesPayload()
	if err != nil {
		t.Fatal(err)
	}
	signedList, err := records.Seal(issuerKey, body)
	listFile := filepath.Join(base, "nodes.cbor")
	if err != nil || os.WriteFile(listFile, signedList, 0o600) != nil {
		t.Fatal("node list", err)
	}
	owner.args = []string{"--agents", "--network", "wasm", "--reach", "network", "--nodes", listFile, "--nodes-issuer", hex.EncodeToString(issuer)}
	stop(nodes[3], syscall.SIGTERM)
	start(owner)
	c := agentControl{owner.dir}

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
	terms, err := c.deploymentTerms(ctx, &pb.DeploymentTermsRequest{Scope: "deploy", Minutes: 60})
	if err != nil {
		t.Fatal("deployment terms:", err)
	}
	d := agentDeployment{request: rand.Text(), name: "shift", build: build, component: sha256.Sum256(data), receipt: sha256.Sum256(raw),
		owner: [32]byte(public), input: input, seconds: terms.Seconds, memory: terms.MemoryBytes, size: len(data), nodes: true}

	// Three nodes are one too few, and the daemon says so.
	if _, err := c.prepare(ctx, d); !errors.Is(err, errAgentNodes) {
		t.Fatal("deployed on three nodes:", err)
	}
	if agents, err := c.list(ctx); err != nil || len(agents) != 0 {
		t.Fatal("a refused agent was kept", err)
	}
	t.Log("three nodes up: refused, because each clone needs its own node and one more keeps the spares")
	start(nodes[3])

	// deploy takes one agent from the request to three serving clones, with
	// the owner's two signatures.
	deploy := func(name string) (id, release []byte, r wasmapp.Release, approval []byte, activation [32]byte) {
		t.Helper()
		d.request, d.name = rand.Text(), name
		draft, err := c.prepare(ctx, d)
		if err != nil {
			for _, n := range append(nodes, owner) {
				t.Logf("%s wrote: %s", n.name, n.said())
			}
			t.Fatal("prepare:", err)
		}
		id, release = draft.Agent.Id, draft.Agent.Release
		signed, err := records.Seal(key, draft.ReleasePayload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.enroll(ctx, id, release, signed); err != nil {
			t.Fatal("enroll:", err)
		}
		if _, err := c.until(ctx, [32]byte(id), pb.Agent_STATE_READY); err != nil {
			t.Fatalf("ready: %v\nnode 1 wrote: %s", err, nodes[0].said())
		}
		proof, err := c.prove(ctx, id, release)
		if err != nil {
			t.Fatal("prove:", err)
		}
		if r, err = wasmapp.VerifyRelease(signed, d.owner, [32]byte(release), time.Now()); err != nil {
			t.Fatal(err)
		}
		payload, err := r.Activation(time.Now())
		activation = sha256.Sum256(payload)
		if err != nil || !bytes.Equal(proof.Activation, activation[:]) {
			t.Fatal("the proof names another activation", err)
		}
		if approval, err = records.Seal(key, payload); err != nil {
			t.Fatal(err)
		}
		if _, err := c.activate(ctx, id, release, approval); err != nil {
			t.Fatal("activate:", err)
		}
		if a, err := c.until(ctx, [32]byte(id), pb.Agent_STATE_SERVING); err != nil || aliveClones(a) != 3 {
			t.Fatal(name, "three serving clones:", a.GetClones(), err)
		}
		return id, release, r, approval, activation
	}
	began := time.Now()
	id, release, r, approval, activation := deploy("shift")
	asked := func(when string) {
		t.Helper()
		a, err := c.until(ctx, [32]byte(id), pb.Agent_STATE_SERVING)
		if err != nil || aliveClones(a) != 3 {
			t.Fatal(when, "three serving clones:", a.GetClones(), err)
		}
		answer, err := c.query(ctx, id, release, receipt.Route, input)
		if err != nil || buildHex(sha256.Sum256(answer.Reply)) != receipt.Expected {
			t.Fatal(when, "the agent's answer:", answer, err)
		}
		t.Logf("%s: three clones serving, clone %d replied %q", when, answer.Slot, answer.Reply)
	}
	asked(fmt.Sprintf("deployed in %s", time.Since(began).Round(time.Second)))

	// Where the clones are: one on each of three nodes, none on the
	// deploying computer, and nothing but spares on the fourth.
	agentDir := filepath.Join(owner.dir, "agents", hex.EncodeToString(id[:8]))
	holds := func(dir, prefix string) (n int) {
		_ = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
			if err == nil && e.IsDir() && strings.HasPrefix(e.Name(), prefix) && filepath.Dir(filepath.Dir(path)) == dir {
				n++
			}
			return nil
		})
		return n
	}
	if entries, _ := os.ReadDir(agentDir); len(entries) == 0 {
		t.Fatal("no folder for the agent")
	} else {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "primary-") || strings.HasPrefix(e.Name(), "spare-") {
				t.Fatal("the deploying computer made a clone:", e.Name())
			}
		}
	}
	if clones(owner) != 0 {
		t.Fatal("the deploying computer runs a clone")
	}
	var spareNode *testDaemon
	for _, n := range nodes {
		primaries, spares := holds(filepath.Join(n.dir, "places"), "primary-"), holds(filepath.Join(n.dir, "places"), "spare-")
		switch {
		case primaries == 1 && spares == 0 && clones(n) == 1:
		case primaries == 0 && spares == 3 && clones(n) == 0 && spareNode == nil:
			spareNode = n
		default:
			t.Fatalf("%s holds %d clones and %d spares of one agent and runs %d", n.name, primaries, spares, clones(n))
		}
	}
	// A node's clones listen on the ports after its own.
	nodeOf := func(endpoint string) *testDaemon {
		t.Helper()
		for i, n := range nodes {
			var port int
			if _, err := fmt.Sscanf(endpoint, "/ip4/"+n.ip+"/tcp/%d", &port); err == nil && port > 42000+1000*i && port <= 42512+1000*i {
				return n
			}
		}
		t.Fatal("no node listens at", endpoint)
		return nil
	}
	if spareNode == nil || nodeOf(r.Endpoints[0]) == nodeOf(r.Endpoints[1]) || nodeOf(r.Endpoints[1]) == nodeOf(r.Endpoints[2]) || nodeOf(r.Endpoints[0]) == nodeOf(r.Endpoints[2]) {
		t.Fatal("two clones share a node")
	}
	t.Logf("clones on %s, %s and %s. Spares on %s, which runs none", nodeOf(r.Endpoints[0]).name, nodeOf(r.Endpoints[1]).name, nodeOf(r.Endpoints[2]).name, spareNode.name)

	// The owner's computer goes to sleep. Another computer of the owner,
	// holding the same reader key, asks the clones directly from here on.
	stop(owner, syscall.SIGTERM)
	readerDir := filepath.Join(base, "reader")
	if out, err := exec.Command("cp", "-Rp", filepath.Join(agentDir, "reader"), readerDir).CombinedOutput(); err != nil {
		t.Fatal("copy the reader", err, string(out))
	}
	lock, err := profile.OpenExisting(readerDir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	readerID, err := peer.LoadExisting(lock.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer readerID.Close()
	cfg := p2p.Config{Enabled: true, Network: "wasm", OutboundOnly: true, Reach: loopback.Network}
	primary := func(slot int) wasmapp.Spare {
		return wasmapp.Spare{Slot: uint64(slot), Key: r.Providers[slot-1], Endpoint: r.Endpoints[slot-1]}
	}
	spare := func(slot int) wasmapp.Spare { s, _ := r.SpareFor(uint64(slot)); return s }
	for slot := 1; slot <= 3; slot++ {
		a, b := primary(slot), spare(slot)
		cfg.Invited = append(cfg.Invited, a.Key[:], b.Key[:])
	}
	reader, err := p2p.Start(ctx, readerID, cfg)
	if err != nil {
		t.Fatal("reader", err)
	}
	defer reader.Close()
	answers := func(m wasmapp.Spare) bool {
		call, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		reply, err := reader.QueryWasm(call, p2p.Contact{PublicKey: m.Key[:], Addrs: []string{m.Endpoint}},
			p2p.WasmRequest{Release: [32]byte(release), Activation: activation, Approval: approval, Route: receipt.Route, Input: input})
		return err == nil && buildHex(sha256.Sum256(reply)) == receipt.Expected
	}
	// A clone answers one request at a time, checks included, so one
	// refusal says nothing.
	up := func(m wasmapp.Spare) bool {
		for range 4 {
			if answers(m) {
				return true
			}
			time.Sleep(700 * time.Millisecond)
		}
		return false
	}
	until := func(what string, limit time.Duration, done func() bool) time.Duration {
		t.Helper()
		from := time.Now()
		for !done() {
			if time.Since(from) > limit {
				t.Fatalf("timed out after %s: %s", limit, what)
			}
			time.Sleep(2 * time.Second)
		}
		return time.Since(from).Round(time.Second)
	}
	for slot := 1; slot <= 3; slot++ {
		if !up(primary(slot)) {
			t.Fatal("with the owner asleep, no answer from clone", slot)
		}
		if answers(spare(slot)) {
			t.Fatal("a spare runs beside its clone", slot)
		}
	}
	t.Log("owner asleep: all three clones answer another computer")

	// The node of the first clone goes off. Its spare appears by itself on
	// the fourth node, and the agent answers all the while.
	first := nodeOf(r.Endpoints[0])
	hook("BUNKER_TEST_NODE_DOWN", first.ip)
	stop(first, syscall.SIGKILL)
	took := until("the spare of clone 1", 3*time.Minute, func() bool {
		if !up(primary(2)) && !up(primary(3)) {
			t.Fatal("the agent stopped answering while a node was off")
		}
		return answers(spare(1))
	})
	if answers(primary(1)) || clones(spareNode) != 1 {
		t.Fatal("after the first node went off:", clones(spareNode), "clones on the spare node")
	}
	t.Logf("%s off: a new clone answered from %s after %s, with nobody asking for it", first.name, spareNode.name, took)

	// A second node goes off. The fourth node already runs a clone of this
	// agent, so it starts no other.
	second := nodeOf(r.Endpoints[1])
	hook("BUNKER_TEST_NODE_DOWN", second.ip)
	stop(second, syscall.SIGKILL)
	for end := time.Now().Add(100 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Second) {
		if answers(spare(2)) || clones(spareNode) != 1 {
			t.Fatal("two clones of one agent on one machine")
		}
		if !up(primary(3)) && !up(spare(1)) {
			t.Fatal("the agent stopped answering with two nodes off")
		}
	}
	t.Logf("%s off too: %s kept to one clone of this agent for 100 s, and two clones still answered", second.name, spareNode.name)

	// Both come back. Each runs its clone again from what it kept, and the
	// spare steps back so that its node is free again.
	hook("BUNKER_TEST_NODE_UP", second.ip)
	start(second)
	took = until("clone 2 after its node came back", 2*time.Minute, func() bool { return answers(primary(2)) })
	t.Logf("%s back: its clone answered after %s", second.name, took)
	hook("BUNKER_TEST_NODE_UP", first.ip)
	start(first)
	took = until("clone 1 after its node came back", 2*time.Minute, func() bool { return answers(primary(1)) })
	back := until("the spare stepping back", 6*time.Minute, func() bool { return clones(spareNode) == 0 })
	if !up(primary(1)) || answers(spare(1)) {
		t.Fatal("after the spare stepped back")
	}
	t.Logf("%s back: its clone answered after %s, and the spare stepped back %s later", first.name, took, back)

	// The owner's computer wakes up and finds three clones serving.
	_ = reader.Close()
	start(owner)
	asked("owner awake")

	// Stopping reaches every node. Removing leaves nothing on them.
	a, err := c.get(ctx, [32]byte(id))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.change(ctx, a, pb.ChangeAgentRequest_CHANGE_STOP, 0); err != nil {
		t.Fatal("stop:", err)
	}
	for _, n := range nodes {
		if clones(n) != 0 {
			t.Fatal(n.name, "still runs a clone of a stopped agent")
		}
	}
	if _, err := c.change(ctx, a, pb.ChangeAgentRequest_CHANGE_REMOVE, 0); err != nil {
		t.Fatal("remove:", err)
	}
	for _, n := range nodes {
		if entries, err := os.ReadDir(filepath.Join(n.dir, "places")); err != nil || len(entries) != 0 {
			t.Fatal(n.name, "kept files of a removed agent", err)
		}
	}
	t.Log("stopped and removed: no clone and no file of the agent is left on any node")

	// BUNKER_TEST_NODE_AGENTS puts that many agents on the same four nodes
	// at once.
	many, _ := strconv.Atoi(os.Getenv("BUNKER_TEST_NODE_AGENTS"))
	if many == 0 {
		return
	}
	free := func() int {
		raw, _ := os.ReadFile("/proc/meminfo")
		for _, line := range strings.Split(string(raw), "\n") {
			var kb int
			if _, err := fmt.Sscanf(line, "MemAvailable: %d kB", &kb); err == nil {
				return kb >> 10
			}
		}
		return 0
	}
	before, began := free(), time.Now()
	type placed struct{ id, release []byte }
	var all []placed
	for i := range many {
		id, release, _, _, _ := deploy(fmt.Sprintf("shift-%d", i+1))
		all = append(all, placed{id, release})
	}
	took = time.Since(began).Round(time.Second)
	for _, a := range all {
		if answer, err := c.query(ctx, a.id, a.release, receipt.Route, input); err != nil || buildHex(sha256.Sum256(answer.Reply)) != receipt.Expected {
			t.Fatal("an agent among many:", answer, err)
		}
	}
	// Each agent has one place on every node and a clone on three of them.
	total := 0
	var spread []string
	for _, n := range nodes {
		places, _ := os.ReadDir(filepath.Join(n.dir, "places"))
		if len(places) != many {
			t.Fatalf("%s holds %d places for %d agents", n.name, len(places), many)
		}
		for _, p := range places {
			dir := filepath.Join(n.dir, "places", p.Name())
			if primaries, _ := filepath.Glob(filepath.Join(dir, "primary-*")); len(primaries) > 1 {
				t.Fatalf("%s holds %d clones of one agent", n.name, len(primaries))
			}
		}
		total += clones(n)
		spread = append(spread, fmt.Sprintf("%s runs %d", n.name, clones(n)))
	}
	if total != 3*many {
		t.Fatalf("%d clones run for %d agents: %s", total, many, strings.Join(spread, ", "))
	}
	t.Logf("%d agents at once: deployed in %s, every one answered. %s. Free memory went from %d MiB to %d MiB", many, took, strings.Join(spread, ", "), before, free())
	for _, p := range all {
		a, err := c.get(ctx, [32]byte(p.id))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.change(ctx, a, pb.ChangeAgentRequest_CHANGE_STOP, 0); err != nil {
			t.Fatal("stop:", err)
		}
		if _, err := c.change(ctx, a, pb.ChangeAgentRequest_CHANGE_REMOVE, 0); err != nil {
			t.Fatal("remove:", err)
		}
	}
	for _, n := range nodes {
		if entries, err := os.ReadDir(filepath.Join(n.dir, "places")); err != nil || len(entries) != 0 || clones(n) != 0 {
			t.Fatal(n.name, "kept something of the removed agents", err)
		}
	}
}
