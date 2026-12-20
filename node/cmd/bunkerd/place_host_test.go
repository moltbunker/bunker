//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

type testNode struct {
	key  ed25519.PublicKey
	addr string
	host *placeHost
	id   *peer.Identity
	off  bool
}

// Four nodes and a deploying daemon in one process. The requests travel as
// the bytes the network would carry, with the caller's key the transport
// would name. No clone runs: the children exit at once.
func placedFixture(t *testing.T, count int) (agentFixture, *agentHost, []*testNode) {
	t.Helper()
	f := newAgentFixture(t)
	deployer, _, _ := ed25519.GenerateKey(nil)
	var nodes []*testNode
	net := agentNet{}
	for i := range count {
		dir := filepath.Join(filepath.Dir(f.profile), fmt.Sprintf("node-%d", i+1))
		if os.Mkdir(dir, 0700) != nil {
			t.Fatal("node folder")
		}
		addr := fmt.Sprintf("/ip4/203.0.113.%d/tcp/4100", 10+i)
		// The node's own identity: it signs its box and opens what an
		// owner seals to it. The deploying side knows it by this key.
		id, err := peer.LoadOrCreate(dir)
		if err != nil {
			t.Fatal("node identity", err)
		}
		t.Cleanup(func() { _ = id.Close() })
		h, err := newPlaceHost(t.Context(), dir, addr, id, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal("open places", err)
		}
		h.exe, h.ip = failingClone(), "127.0.0.1"
		h.first = 42000 + 600*i
		h.free = func(context.Context) (uint64, bool) { return 16 << 30, true }
		t.Cleanup(h.Close)
		key := id.Public()
		nodes = append(nodes, &testNode{key: key, addr: addr, host: h, id: id})
		// The test nodes share one loopback address, so the deploying side
		// is told that address too.
		net.nodes = append(net.nodes, p2p.Contact{PublicKey: key, Addrs: []string{"/ip4/127.0.0.1/tcp/4100"}})
	}
	net.place = func(ctx context.Context, node p2p.Contact, op uint8, body []byte) (uint8, []byte, error) {
		for _, n := range nodes {
			if bytes.Equal(n.key, node.PublicKey) && !n.off {
				return n.host.Place(ctx, deployer, op, body)
			}
		}
		return 0, nil, p2p.ErrProbe
	}
	s, err := newAgentHost(t.Context(), f.profile, net, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal("open agents", err)
	}
	h := s.(*agentHost)
	h.exe = failingClone()
	h.free = func(context.Context) (uint64, bool) { return 16 << 30, true }
	t.Cleanup(h.Close)
	return f, h, nodes
}

func (n *testNode) place(t *testing.T) *hostedPlace {
	t.Helper()
	n.host.mu.Lock()
	defer n.host.mu.Unlock()
	if len(n.host.places) > 1 {
		t.Fatal("a node holds more than one place")
	}
	for _, p := range n.host.places {
		return p
	}
	return nil
}

func TestAgentOnNodes(t *testing.T) {
	f, h, nodes := placedFixture(t, 4)
	req := f.request("on-nodes", 600)
	req.Placement = v1.PrepareAgentRequest_PLACEMENT_NODES

	// Three nodes are one too few. Nothing stays behind, here or there.
	nodes[3].off = true
	if _, _, err := h.Prepare(t.Context(), req); !errors.Is(err, api.ErrAgentNodes) {
		t.Fatal("deployed with three nodes:", err)
	}
	if agents, _, _ := h.Snapshot(); len(agents) != 0 {
		t.Fatal("a refused agent was kept")
	}
	if entries, _ := os.ReadDir(h.root); len(entries) > 1 {
		t.Fatal("a refused agent left a folder")
	}
	for i, n := range nodes[:3] {
		if n.place(t) != nil {
			t.Fatal("a refused agent kept its place on node", i+1)
		}
	}
	nodes[3].off = false

	a, payload := f.prepare(t, h, req)
	r, err := records.DecodeUnsigned[wasmapp.Release](payload)
	if err != nil || len(r.Spares) != 3 {
		t.Fatal("release", err)
	}
	// Every clone has its own node. One more node keeps all three spares
	// and no clone. No node was asked for the same agent twice.
	var first, spares *testNode
	clones := 0
	for i, n := range nodes {
		p := n.place(t)
		if p == nil {
			t.Fatal("no place on node", i+1)
		}
		primaries, held := 0, 0
		for slot, role := range p.record.Slots {
			switch role {
			case rolePrimary:
				primaries++
				if p.record.Keys[slot] != fleetHex(r.Providers[slot]) || p.record.Endpoints[slot] != r.Endpoints[slot] {
					t.Fatal("the release names another clone than node", i+1, "offered")
				}
				if slot == 0 {
					first = n
				}
			case roleSpare:
				held++
				if s, _ := r.SpareFor(uint64(slot + 1)); p.record.Keys[slot] != fleetHex(s.Key) || p.record.Endpoints[slot] != s.Endpoint {
					t.Fatal("the release names another spare than node", i+1, "offered")
				}
			}
		}
		switch {
		case primaries == 1 && held == 0:
			clones++
		case primaries == 0 && held == 3:
			spares = n
		default:
			t.Fatal("node", i+1, "holds", primaries, "clones and", held, "spares of one agent")
		}
	}
	if clones != 3 || spares == nil || first == nil {
		t.Fatal("clones on", clones, "nodes")
	}
	if entries, _ := os.ReadDir(filepath.Join(h.root, hex.EncodeToString(a.Id[:8]))); len(entries) == 0 {
		t.Fatal("no folder for the agent")
	} else {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "primary-") || strings.HasPrefix(e.Name(), "spare-") {
				t.Fatal("the deploying computer made a clone of its own:", e.Name())
			}
		}
	}

	deployer, _ := hex.DecodeString(first.place(t).record.Requester)
	stranger, _, _ := ed25519.GenerateKey(nil)
	id := [32]byte(a.Id)
	say := func(n *testNode, from []byte, op uint8, message any) uint8 {
		t.Helper()
		body, err := records.Canonical(message)
		if err != nil {
			t.Fatal(err)
		}
		status, _, err := n.host.Place(t.Context(), from, op, body)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	// A second clone of the same agent on one machine is refused, whoever
	// asks and whatever slot it is for.
	again := askMessage{Owner: r.Owner, Agent: id, Primary: 2, Memory: r.Memory, Size: r.Size, Until: r.Expires}
	again.Reader, _ = wasmapp.Digest(first.place(t).record.Reader)
	again.Observer, _ = wasmapp.Digest(first.place(t).record.Observer)
	for _, n := range []*testNode{first, spares} {
		for _, from := range [][]byte{deployer, stranger} {
			if say(n, from, placeAsk, again) != placeRefused {
				t.Fatal("a node offered a second clone of one agent")
			}
		}
	}
	both := again
	both.Agent, both.Primary, both.Spares = sha256.Sum256([]byte("another")), 1, []uint64{2}
	if say(first, deployer, placeAsk, both) != placeRefused {
		t.Fatal("a node offered a clone and a spare of one agent")
	}
	// Only the daemon that asked for a place may change it.
	signed := f.seal(t, f.key, payload)
	for op, message := range map[uint8]any{
		placeEnroll:   enrollMessage{Agent: id, Release: [32]byte(a.Release), Signed: signed},
		placeActivate: signedMessage{Agent: id, Release: [32]byte(a.Release), Signed: signed},
		placeStop:     agentMessage{Agent: id},
		placeDrop:     agentMessage{Agent: id},
	} {
		if say(first, stranger, op, message) != placeRefused {
			t.Fatal("a stranger changed a place with request", op)
		}
	}
	// A release that another key signed, or one for another agent, is not
	// what this node offered.
	_, other, _ := ed25519.GenerateKey(nil)
	forged := f.seal(t, other, payload)
	if say(first, deployer, placeEnroll, enrollMessage{Agent: id, Release: [32]byte(a.Release), Signed: forged}) != placeRefused {
		t.Fatal("a node took a release its owner did not sign")
	}
	if p := first.place(t); p.release != [32]byte{} {
		t.Fatal("a refused release was stored")
	}

	// The owner signs. Every node gets the release, and the node of the
	// first clone gets the program.
	if _, err := h.Enroll(t.Context(), id, [32]byte(a.Release), signed); err != nil {
		t.Fatal("enroll", err)
	}
	wait := func(what string, done func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !done(); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("timed out:", what)
			}
		}
	}
	has := func(n *testNode, name string) bool {
		_, err := os.Lstat(filepath.Join(n.place(t).dir, name))
		return err == nil
	}
	wait("the release on every node", func() bool {
		for _, n := range nodes {
			if !has(n, "pins") || !has(n, agentWishFile) {
				return false
			}
		}
		return has(first, "agent.wasm")
	})
	program, _ := os.ReadFile(filepath.Join(f.build, "agent.wasm"))
	if got, err := os.ReadFile(filepath.Join(first.place(t).dir, "agent.wasm")); err != nil || !bytes.Equal(got, program) {
		t.Fatal("the program on the first node", err)
	}
	for _, n := range nodes {
		if n != first && has(n, "agent.wasm") {
			t.Fatal("a node that fetches from its peers was sent the program")
		}
	}
	// The activation follows the same way.
	body, err := r.Activation(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Activate(t.Context(), id, [32]byte(a.Release), f.seal(t, f.key, body)); err != nil {
		t.Fatal("activate", err)
	}
	wait("the activation on every node", func() bool {
		for _, n := range nodes {
			if !has(n, "activation.hex") {
				return false
			}
		}
		return true
	})

	// Stopping needs every node. Removing then leaves nothing on them.
	nodes[1].off = true
	if _, err := h.Change(t.Context(), id, [32]byte(a.Release), v1.ChangeAgentRequest_CHANGE_STOP, 0); !errors.Is(err, api.ErrAgentNode) {
		t.Fatal("stopped with a silent node:", err)
	}
	if agentState(t, h, a.Id) == v1.Agent_STATE_STOPPED {
		t.Fatal("shown as stopped while a node may still run a clone")
	}
	nodes[1].off = false
	if _, err := h.Change(t.Context(), id, [32]byte(a.Release), v1.ChangeAgentRequest_CHANGE_STOP, 0); err != nil {
		t.Fatal("stop", err)
	}
	stopped := func() {
		t.Helper()
		for i, n := range nodes {
			if has(n, agentWishFile) {
				t.Fatal("node", i+1, "would run the clone again")
			}
		}
	}
	stopped()
	// Starting asks every node to run its clone again, from what it kept.
	if _, err := h.Change(t.Context(), id, [32]byte(a.Release), v1.ChangeAgentRequest_CHANGE_START, 0); err != nil {
		t.Fatal("start", err)
	}
	wait("every node running again", func() bool {
		for _, n := range nodes {
			if !has(n, agentWishFile) {
				return false
			}
		}
		return true
	})
	// A node that is off cannot forget the agent, so the record that could
	// still stop its clone stays.
	if _, err := h.Change(t.Context(), id, [32]byte(a.Release), v1.ChangeAgentRequest_CHANGE_STOP, 0); err != nil {
		t.Fatal("second stop", err)
	}
	stopped()
	nodes[2].off = true
	if _, err := h.Change(t.Context(), id, [32]byte(a.Release), v1.ChangeAgentRequest_CHANGE_REMOVE, 0); !errors.Is(err, api.ErrAgentNode) {
		t.Fatal("removed with a silent node:", err)
	}
	nodes[2].off = false
	if _, err := h.Change(t.Context(), id, [32]byte(a.Release), v1.ChangeAgentRequest_CHANGE_REMOVE, 0); err != nil {
		t.Fatal("remove", err)
	}
	for i, n := range nodes {
		if n.place(t) != nil {
			t.Fatal("node", i+1, "kept a removed agent")
		}
		if entries, err := os.ReadDir(n.host.root); err != nil || len(entries) != 0 {
			t.Fatal("node", i+1, "kept files of a removed agent", err)
		}
	}
	if _, err := os.Lstat(filepath.Join(h.root, hex.EncodeToString(a.Id[:8]))); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the agent's folder is still here")
	}
}

// A node that missed the release is told to stop while this daemon is still
// handing the release out. After the stop was answered, nothing enrolls
// that node again.
func TestStopEndsDelivery(t *testing.T) {
	f, h, nodes := placedFixture(t, 4)
	req := f.request("stop-delivery", 600)
	req.Placement = v1.PrepareAgentRequest_PLACEMENT_NODES
	a, payload := f.prepare(t, h, req)
	var spare *testNode
	for _, n := range nodes {
		if n.place(t).record.Slots[0] == roleSpare {
			spare = n
		}
	}
	spare.off = true
	inner := h.net.place
	h.net.place = func(ctx context.Context, node p2p.Contact, op uint8, body []byte) (uint8, []byte, error) {
		if op == placeStop {
			if bytes.Equal(node.PublicKey, spare.key) {
				spare.off = false
			} else {
				// Longer than the pause between two rounds of delivery.
				time.Sleep(2500 * time.Millisecond)
			}
		}
		return inner(ctx, node, op, body)
	}
	id := [32]byte(a.Id)
	if _, err := h.Enroll(t.Context(), id, [32]byte(a.Release), f.seal(t, f.key, payload)); err != nil {
		t.Fatal("enroll", err)
	}
	wish := func(n *testNode) bool {
		_, err := os.Lstat(filepath.Join(n.place(t).dir, agentWishFile))
		return err == nil
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if enrolled := 0; true {
			for _, n := range nodes {
				if n != spare && wish(n) {
					enrolled++
				}
			}
			if enrolled == 3 {
				break
			}
		}
		if time.Now().After(end) {
			t.Fatal("the three nodes that were on never got the release")
		}
	}
	if _, err := h.Change(t.Context(), id, [32]byte(a.Release), v1.ChangeAgentRequest_CHANGE_STOP, 0); err != nil {
		t.Fatal("stop", err)
	}
	time.Sleep(500 * time.Millisecond)
	for i, n := range nodes {
		if wish(n) {
			t.Fatal("node", i+1, "runs again after a stop that was answered")
		}
	}
}

// A node restarts and a stop reaches it before it has run its places again.
// The stop was answered, so the place stays stopped.
func TestStopBeforeResume(t *testing.T) {
	f, h, nodes := placedFixture(t, 4)
	req := f.request("stop-resume", 600)
	req.Placement = v1.PrepareAgentRequest_PLACEMENT_NODES
	a, payload := f.prepare(t, h, req)
	id := [32]byte(a.Id)
	if _, err := h.Enroll(t.Context(), id, [32]byte(a.Release), f.seal(t, f.key, payload)); err != nil {
		t.Fatal("enroll", err)
	}
	var n *testNode
	for _, x := range nodes {
		if x.place(t).record.Slots[1] == rolePrimary {
			n = x
		}
	}
	wish := func(dir string) bool { _, err := os.Lstat(filepath.Join(dir, agentWishFile)); return err == nil }
	for end := time.Now().Add(20 * time.Second); !wish(n.place(t).dir); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the node never ran its clone")
		}
	}
	n.host.Close()
	again, err := newPlaceHost(t.Context(), filepath.Dir(n.host.root), n.addr, n.id, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	again.exe, again.ip, again.first, again.free = failingClone(), "127.0.0.1", n.host.first, n.host.free
	t.Cleanup(again.Close)
	p := again.places[id]
	if p == nil {
		t.Fatal("the place did not come back with the node")
	}
	requester, _ := hex.DecodeString(p.record.Requester)
	body, _ := records.Canonical(agentMessage{Agent: id})
	// An earlier request holds the place for a moment. The stop waits
	// for it first, then the node's own start-up.
	p.change <- struct{}{}
	var work sync.WaitGroup
	var status uint8
	work.Go(func() { status, _, _ = again.Place(t.Context(), requester, placeStop, body) })
	time.Sleep(200 * time.Millisecond)
	work.Go(again.Resume)
	time.Sleep(200 * time.Millisecond)
	<-p.change
	work.Wait()
	again.mu.Lock()
	running := p.run != nil
	again.mu.Unlock()
	if status != placeOK || wish(p.dir) || running {
		t.Fatal("after a stop that was answered:", status, wish(p.dir), running)
	}
}

// The owner signs after the nodes forgot the offer. The agent never
// starts, and can still be stopped and removed.
func TestSignatureAfterTheOfferEnded(t *testing.T) {
	f, h, nodes := placedFixture(t, 4)
	req := f.request("late", 600)
	req.Placement = v1.PrepareAgentRequest_PLACEMENT_NODES
	a, payload := f.prepare(t, h, req)
	id := [32]byte(a.Id)
	for i, n := range nodes {
		p := n.place(t)
		n.host.mu.Lock()
		p.record.Created -= int64((placePending + time.Minute) / time.Second)
		n.host.mu.Unlock()
		n.host.sweep()
		if n.place(t) != nil {
			t.Fatal("node", i+1, "kept an offer nobody signed for")
		}
	}
	if _, err := h.Enroll(t.Context(), id, [32]byte(a.Release), f.seal(t, f.key, payload)); err != nil {
		t.Fatal("enroll", err)
	}
	if _, err := h.Change(t.Context(), id, [32]byte(a.Release), v1.ChangeAgentRequest_CHANGE_STOP, 0); err != nil {
		t.Fatal("stop", err)
	}
	if _, err := h.Change(t.Context(), id, [32]byte(a.Release), v1.ChangeAgentRequest_CHANGE_REMOVE, 0); err != nil {
		t.Fatal("remove", err)
	}
	if agents, _, _ := h.Snapshot(); len(agents) != 0 {
		t.Fatal("the agent is still listed")
	}
}
