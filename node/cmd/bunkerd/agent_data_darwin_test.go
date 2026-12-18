//go:build darwin && arm64 && cgo

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/agentdata"
	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

// dataGrant is what the owner's signer answers: the signed record, one
// wrapped key for each holder and, for the test only, the private half.
type dataGrant struct {
	record agentdata.Record
	signed []byte
	digest [32]byte
	wraps  [][]byte
	secret *ecdh.PrivateKey
}

// sealData seals a 32-byte key to a node box the way the signer does.
func sealData(t *testing.T, box, digest [32]byte, secret []byte) []byte {
	t.Helper()
	pub, err := ecdh.X25519().NewPublicKey(box[:])
	if err != nil {
		t.Fatal(err)
	}
	to, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	info := slices.Concat([]byte("bunker/agent-data/key/v1\x00"), digest[:], box[:])
	wrap, err := hpke.Seal(to, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, secret)
	if err != nil || len(wrap) != agentdata.WrapBytes {
		t.Fatal("seal", err, len(wrap))
	}
	return wrap
}

// grantData signs a record with key. change may alter the record before it
// is signed. secret is the agent key, or nil for a new one.
func grantData(t *testing.T, key ed25519.PrivateKey, agent [32]byte, epoch uint64, issued int64, secret *ecdh.PrivateKey,
	change func(*agentdata.Record), boxes ...[32]byte) dataGrant {
	t.Helper()
	if secret == nil {
		var err error
		if secret, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	holders := slices.Clone(boxes)
	if holders == nil {
		holders = [][32]byte{}
	}
	slices.SortFunc(holders, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	g := dataGrant{secret: secret, record: agentdata.Record{Domain: agentdata.Domain, Version: 1, Network: placeNetwork,
		Owner: [32]byte(key.Public().(ed25519.PublicKey)), Agent: agent, Epoch: epoch, Key: [32]byte(secret.PublicKey().Bytes()),
		Holders: holders, Issued: issued}}
	if change != nil {
		change(&g.record)
	}
	payload, err := records.Canonical(g.record)
	if err != nil {
		t.Fatal(err)
	}
	if g.signed, err = records.Seal(key, payload); err != nil {
		t.Fatal(err)
	}
	g.digest = sha256.Sum256(payload)
	g.wraps = [][]byte{}
	for _, h := range g.record.Holders {
		g.wraps = append(g.wraps, sealData(t, h, g.digest, secret.Bytes()))
	}
	return g
}

// reply is the signer's answer as the owner's daemon receives it.
func (g dataGrant) reply(t *testing.T) []byte {
	t.Helper()
	raw, err := records.Canonical(struct {
		_      struct{} `cbor:",toarray"`
		Signed []byte
		Wraps  [][]byte
	}{Signed: g.signed, Wraps: g.wraps})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// wrapFor is the wrap of one box, or nil.
func (g dataGrant) wrapFor(box [32]byte) []byte {
	if i := g.record.Holder(box); i >= 0 {
		return g.wraps[i]
	}
	return nil
}

func testBox(t *testing.T, n *testNode) [32]byte {
	t.Helper()
	box, _, err := nodeBox(n.id)
	if err != nil {
		t.Fatal(err)
	}
	return box
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !done(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out:", what)
		}
	}
}

// placedAgent prepares an agent on nodes.
func placedAgent(t *testing.T, f agentFixture, h *agentHost, name string) (*v1.Agent, []byte) {
	t.Helper()
	req := f.request(name, 600)
	req.Placement = v1.PrepareAgentRequest_PLACEMENT_NODES
	return f.prepare(t, h, req)
}

// enrollPlaced signs the release and waits until every node that holds a
// place has stored it.
func enrollPlaced(t *testing.T, f agentFixture, h *agentHost, nodes []*testNode, a *v1.Agent, payload []byte) {
	t.Helper()
	if _, err := h.Enroll(t.Context(), [32]byte(a.Id), [32]byte(a.Release), f.seal(t, f.key, payload)); err != nil {
		t.Fatal("enroll", err)
	}
	waitFor(t, "the release on every node", func() bool {
		for _, n := range nodes {
			if p := n.place(t); p != nil {
				n.host.mu.Lock()
				enrolled := p.release != [32]byte{}
				n.host.mu.Unlock()
				if !enrolled {
					return false
				}
			}
		}
		return true
	})
}

// storedData is what a node keeps for the agent, if anything.
func storedData(t *testing.T, n *testNode) (dataMessage, bool) {
	t.Helper()
	p := n.place(t)
	if p == nil {
		return dataMessage{}, false
	}
	return readPlaceData(p.dir)
}

// A node answers its own signed box to anyone. It keeps only the newest
// record that the owner of the place signed for this agent and this
// network, and only with a wrap that opens to the signed key when the
// record names it. A take-back leaves no wrap behind.
func TestPlaceDataOnNode(t *testing.T) {
	f, h, nodes := placedFixture(t, 4)
	n, other := nodes[0], nodes[1]
	a, payload := placedAgent(t, f, h, "data-node")
	id := [32]byte(a.Id)
	deployer, _ := hex.DecodeString(n.place(t).record.Requester)
	stranger, _, _ := ed25519.GenerateKey(nil)
	say := func(n *testNode, from []byte, op uint8, message any) (uint8, []byte) {
		t.Helper()
		body, err := records.Canonical(message)
		if err != nil {
			t.Fatal(err)
		}
		status, reply, err := n.host.Place(t.Context(), from, op, body)
		if err != nil {
			t.Fatal(err)
		}
		return status, reply
	}

	// The box verifies under the node's own key and under no other.
	boxes := map[*testNode][32]byte{}
	for i, x := range nodes {
		status, reply := say(x, stranger, placeBox, agentMessage{Agent: [32]byte{9}})
		box, err := peer.VerifyBox(reply, placeNetwork, x.key)
		if status != placeOK || err != nil || box != testBox(t, x) {
			t.Fatal("node", i+1, "box", status, err)
		}
		if _, err := peer.VerifyBox(reply, placeNetwork, nodes[(i+1)%len(nodes)].key); err == nil {
			t.Fatal("a box verified under another node's key")
		}
		boxes[x] = box
	}
	all := [][32]byte{boxes[nodes[0]], boxes[nodes[1]], boxes[nodes[2]], boxes[nodes[3]]}
	now := time.Now().Unix()
	data := func(g dataGrant, wrap []byte) dataMessage {
		if wrap == nil {
			wrap = []byte{}
		}
		return dataMessage{Agent: id, Signed: g.signed, Wrap: wrap}
	}
	refused := func(why string, x *testNode, from []byte, m dataMessage) {
		t.Helper()
		before, had := storedData(t, x)
		if status, _ := say(x, from, placeData, m); status != placeRefused {
			t.Fatal("a node took", why, status)
		}
		if after, has := storedData(t, x); has != had || !bytes.Equal(after.Signed, before.Signed) || !bytes.Equal(after.Wrap, before.Wrap) {
			t.Fatal("a refused record changed what the node keeps:", why)
		}
	}

	// Before the owner signed the release the place takes nothing.
	open1 := grantData(t, f.key, id, 1, now, nil, nil, all...)
	refused("a record before enrollment", n, deployer, data(open1, open1.wrapFor(boxes[n])))
	enrollPlaced(t, f, h, nodes, a, payload)
	// Not from anyone but the daemon that asked for the place, and not for
	// an agent the node does not hold.
	refused("a record from a stranger", n, stranger, data(open1, open1.wrapFor(boxes[n])))
	unknown := data(open1, open1.wrapFor(boxes[n]))
	unknown.Agent = [32]byte{9}
	if status, _ := say(n, deployer, placeData, unknown); status != placeRefused {
		t.Fatal("a node took a record for an agent it does not hold")
	}

	// Signed by another owner, under another owner's name, for another
	// agent or another network.
	_, otherKey, _ := ed25519.GenerateKey(nil)
	foreign := grantData(t, otherKey, id, 1, now, nil, nil, all...)
	refused("another owner's record", n, deployer, data(foreign, foreign.wrapFor(boxes[n])))
	forged := grantData(t, f.key, id, 1, now, nil, nil, all...)
	forged.signed, _ = records.Seal(otherKey, mustCanonical(t, forged.record))
	refused("a record in the owner's name that another key signed", n, deployer, data(forged, forged.wrapFor(boxes[n])))
	elsewhere := grantData(t, f.key, sha256.Sum256([]byte("another agent")), 1, now, nil, nil, all...)
	refused("a record for another agent", n, deployer, data(elsewhere, elsewhere.wrapFor(boxes[n])))
	network := grantData(t, f.key, id, 1, now, nil, func(r *agentdata.Record) { r.Network = "test-net" }, all...)
	refused("a record for another network", n, deployer, data(network, network.wrapFor(boxes[n])))
	refused("a take-back for another network", n, deployer, data(grantData(t, f.key, id, 9, now, nil, func(r *agentdata.Record) { r.Network = "test-net" }), nil))
	damaged := bytes.Clone(open1.signed)
	damaged[len(damaged)-70] ^= 1
	refused("a changed record", n, deployer, dataMessage{Agent: id, Signed: damaged, Wrap: open1.wrapFor(boxes[n])})

	// A named node needs its own wrap, under this record, holding the
	// key the owner signed.
	refused("a named node without a wrap", n, deployer, data(open1, nil))
	refused("another node's wrap", n, deployer, data(open1, open1.wrapFor(boxes[other])))
	twin := grantData(t, f.key, id, 1, now+1, open1.secret, nil, all...)
	refused("a wrap under another record", n, deployer, data(open1, twin.wrapFor(boxes[n])))
	stray, _ := ecdh.X25519().GenerateKey(rand.Reader)
	refused("a wrap of a key the owner did not sign", n, deployer, data(open1, sealData(t, boxes[n], open1.digest, stray.Bytes())))
	refused("a short wrap", n, deployer, data(open1, open1.wrapFor(boxes[n])[:agentdata.WrapBytes-1]))
	// A node the record does not name takes no wrap at all.
	others := grantData(t, f.key, id, 1, now, nil, nil, boxes[other])
	refused("a wrap for a node the record does not name", n, deployer, data(others, others.wrapFor(boxes[other])))

	// The good record. The node keeps the wrap and it opens to the key.
	if status, _ := say(n, deployer, placeData, data(open1, open1.wrapFor(boxes[n]))); status != placeOK {
		t.Fatal("a node refused its own wrap", status)
	}
	held := func(x *testNode, g dataGrant) {
		t.Helper()
		m, ok := storedData(t, x)
		if !ok || !bytes.Equal(m.Signed, g.signed) || m.Agent != id {
			t.Fatal("the node does not keep the record", ok)
		}
		if g.record.Holder(boxes[x]) < 0 {
			if len(m.Wrap) != 0 {
				t.Fatal("a node the record does not name keeps a wrap")
			}
			return
		}
		key, err := agentdata.Unwrap(x.id, placeNetwork, g.record, g.digest, m.Wrap)
		if err != nil || !key.Equal(g.secret) {
			t.Fatal("the kept wrap does not open to the signed key", err)
		}
		if st, err := os.Lstat(filepath.Join(x.place(t).dir, placeDataFile)); err != nil || st.Mode() != 0600 {
			t.Fatal("the data file is not private", err)
		}
	}
	held(n, open1)
	// The same record again is fine, whatever wrap came with it.
	for _, wrap := range [][]byte{open1.wrapFor(boxes[n]), nil} {
		if status, _ := say(n, deployer, placeData, data(open1, wrap)); status != placeOK {
			t.Fatal("the same record twice was refused", status)
		}
		held(n, open1)
	}
	// Another record of the same epoch and time is not newer.
	rival := grantData(t, f.key, id, 1, now, nil, nil, all...)
	refused("another record of the same epoch and time", n, deployer, data(rival, rival.wrapFor(boxes[n])))

	// A node the record does not name keeps it without a wrap.
	if status, _ := say(nodes[2], deployer, placeData, data(others, nil)); status != placeOK {
		t.Fatal("an unnamed node refused the record", status)
	}
	held(nodes[2], others)

	// The owner takes the key back. The wrap goes with the old record, and
	// the old record cannot come back.
	back := grantData(t, f.key, id, 2, now, nil, nil)
	if status, _ := say(n, deployer, placeData, data(back, nil)); status != placeOK {
		t.Fatal("take-back refused", status)
	}
	held(n, back)
	raw, err := os.ReadFile(filepath.Join(n.place(t).dir, placeDataFile))
	if err != nil || bytes.Contains(raw, open1.wrapFor(boxes[n])) {
		t.Fatal("the old wrap is still on disk", err)
	}
	refused("the old record after a take-back", n, deployer, data(open1, open1.wrapFor(boxes[n])))
	refused("a take-back with a wrap", n, deployer, data(grantData(t, f.key, id, 3, now, nil, nil), open1.wrapFor(boxes[n])))
	// In one epoch the later record wins, and the earlier one stays out.
	later := grantData(t, f.key, id, 2, now+5, nil, nil, all...)
	if status, _ := say(n, deployer, placeData, data(later, later.wrapFor(boxes[n]))); status != placeOK {
		t.Fatal("a later record of the same epoch was refused", status)
	}
	held(n, later)
	refused("an earlier record of the same epoch", n, deployer, data(back, nil))
	again := grantData(t, f.key, id, 3, now, nil, nil)
	if status, _ := say(n, deployer, placeData, data(again, nil)); status != placeOK {
		t.Fatal("second take-back refused", status)
	}
	held(n, again)

	// The record survives a restart of the node, and so does the order.
	dir := filepath.Dir(n.host.root)
	n.host.Close()
	restarted, err := newPlaceHost(t.Context(), dir, n.addr, n.id, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	restarted.exe, restarted.ip, restarted.first, restarted.free = "/usr/bin/false", "127.0.0.1", n.host.first, n.host.free
	t.Cleanup(restarted.Close)
	n.host = restarted
	held(n, again)
	refused("an older record after a restart", n, deployer, data(later, later.wrapFor(boxes[n])))

	// A node without an identity gives no box and takes no record.
	keep := restarted.id
	restarted.id = nil
	if status, _ := say(n, stranger, placeBox, agentMessage{Agent: id}); status != placeRefused {
		t.Fatal("a node without an identity answered a box")
	}
	refused("a record on a node without an identity", n, deployer, data(grantData(t, f.key, id, 4, now, nil, nil), nil))
	restarted.id = keep

	// The file goes with the place.
	placeDir := n.place(t).dir
	if status, _ := say(n, deployer, placeDrop, agentMessage{Agent: id}); status != placeOK {
		t.Fatal("drop", status)
	}
	if _, err := os.Lstat(placeDir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the place folder, and the record in it, stayed", err)
	}
}

func mustCanonical(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := records.Canonical(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// dataView is the agent as the owner's daemon shows it.
func dataView(t *testing.T, h *agentHost, id []byte) *v1.Agent {
	t.Helper()
	agents, _, _ := h.Snapshot()
	for _, a := range agents {
		if bytes.Equal(a.Id, id) {
			if err := rpc.CheckAgent(a); err != nil {
				t.Fatal("the daemon shows an impossible agent", err)
			}
			return a
		}
	}
	t.Fatal("agent not listed")
	return nil
}

// The owner's daemon plans and takes the signer's answer. It seals a key
// only to nodes that host the agent, are on the signed list and signed
// their box with the listed key. Every node learns the newest record, the
// ones that were off as soon as they are reached.
func TestAgentDataOwner(t *testing.T) {
	f, h, nodes := placedFixture(t, 5)
	ctx := t.Context()

	// An agent that runs here has nobody to give the key to.
	local, _ := f.prepare(t, h, f.request("data-local", 600))
	if _, err := h.PlanData(ctx, [32]byte(local.Id), [32]byte(local.Release), true); !errors.Is(err, api.ErrAgentLocal) {
		t.Fatal("planned data for a local agent:", err)
	}
	someone := grantData(t, f.key, [32]byte(local.Id), 1, time.Now().Unix(), nil, nil)
	if _, err := h.Data(ctx, [32]byte(local.Id), [32]byte(local.Release), someone.reply(t)); !errors.Is(err, api.ErrAgentLocal) {
		t.Fatal("took data for a local agent:", err)
	}

	// Before the owner signed the release there is nothing to plan.
	a, payload := placedAgent(t, f, h, "data-owner")
	id, release := [32]byte(a.Id), [32]byte(a.Release)
	if _, err := h.PlanData(ctx, id, release, true); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("planned data before enrollment:", err)
	}
	if _, err := h.PlanData(ctx, id, [32]byte{1}, true); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("planned data for another release:", err)
	}
	enrollPlaced(t, f, h, nodes, a, payload)
	var hosting []*testNode
	var outsider *testNode
	for _, n := range nodes {
		if n.place(t) != nil {
			hosting = append(hosting, n)
		} else {
			outsider = n
		}
	}
	if len(hosting) != 4 || outsider == nil {
		t.Fatal("hosting nodes", len(hosting))
	}
	var boxes [][32]byte
	for _, n := range hosting {
		boxes = append(boxes, testBox(t, n))
	}
	agentFile := filepath.Join(h.root, hex.EncodeToString(id[:8]), agentDataFile)
	if _, err := os.Lstat(filepath.Dir(agentFile)); err != nil {
		t.Fatal("agent folder", err)
	}
	unchanged := func(why string, want []byte, wantNode map[*testNode][]byte) {
		t.Helper()
		got, err := os.ReadFile(agentFile)
		if want == nil && !errors.Is(err, fs.ErrNotExist) || want != nil && !bytes.Equal(got, want) {
			t.Fatal("the agent's record changed after", why, err)
		}
		for _, n := range hosting {
			m, ok := storedData(t, n)
			if w := wantNode[n]; w == nil && ok || w != nil && (!ok || !bytes.Equal(m.Signed, w)) {
				t.Fatal("a node's record changed after", why)
			}
		}
	}

	// Nothing to take back yet.
	if _, err := h.PlanData(ctx, id, release, false); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("planned to take back what nobody holds:", err)
	}
	// Every hosting node must be on the signed list, answer, and sign its
	// box with the listed key.
	list := h.net.nodes
	h.net.nodes = slices.DeleteFunc(slices.Clone(list), func(c p2p.Contact) bool { return bytes.Equal(c.PublicKey, hosting[2].key) })
	if _, err := h.PlanData(ctx, id, release, true); !errors.Is(err, api.ErrAgentTrust) {
		t.Fatal("planned with a node that is off the signed list:", err)
	}
	h.net.nodes = list
	hosting[1].off = true
	if _, err := h.PlanData(ctx, id, release, true); !errors.Is(err, api.ErrAgentNode) {
		t.Fatal("planned with a silent node:", err)
	}
	hosting[1].off = false
	// A box that another node signed, as a node in the middle would send.
	inner := h.net.place
	_, impostor, _ := nodeBox(outsider.id)
	h.net.place = func(ctx context.Context, node p2p.Contact, op uint8, body []byte) (uint8, []byte, error) {
		if op == placeBox && bytes.Equal(node.PublicKey, hosting[0].key) {
			return placeOK, impostor, nil
		}
		return inner(ctx, node, op, body)
	}
	if _, err := h.PlanData(ctx, id, release, true); !errors.Is(err, api.ErrAgentTrust) {
		t.Fatal("planned with a box that another node signed:", err)
	}
	h.net.place = inner

	plan, err := h.PlanData(ctx, id, release, true)
	if err != nil {
		t.Fatal("plan", err)
	}
	plan.RequestId = "plan"
	if plan.Network != placeNetwork || plan.Epoch != 1 || plan.Holders != agentdata.HolderArg(boxes) || len(plan.Holders) != 4*64 ||
		time.Now().Unix()-int64(plan.IssuedUnix) > 5 || rpc.CheckAgentReply(plan) != nil {
		t.Fatal("plan", plan)
	}
	for i := 64; i < len(plan.Holders); i += 64 {
		if plan.Holders[i-64:i] >= plan.Holders[i:i+64] {
			t.Fatal("holders not in rising order")
		}
	}
	unchanged("a plan", nil, nil)

	// What the daemon refuses from the signer changes nothing.
	issued := int64(plan.IssuedUnix)
	good := grantData(t, f.key, id, 1, issued, nil, nil, boxes...)
	_, otherKey, _ := ed25519.GenerateKey(nil)
	tampered := good.reply(t)
	tampered[len(tampered)-agentdata.WrapBytes*4-70] ^= 1
	short := good
	short.wraps = good.wraps[:3]
	stray, _ := ecdh.X25519().GenerateKey(rand.Reader)
	for _, c := range []struct {
		why   string
		reply []byte
		want  error
	}{
		{"a changed answer", tampered, api.ErrAgentInvalid},
		{"a record for another agent", grantData(t, f.key, sha256.Sum256([]byte("other")), 1, issued, nil, nil, boxes...).reply(t), api.ErrAgentInvalid},
		{"another owner's record", grantData(t, otherKey, id, 1, issued, nil, nil, boxes...).reply(t), api.ErrAgentInvalid},
		{"a record for another network", grantData(t, f.key, id, 1, issued, nil, func(r *agentdata.Record) { r.Network = "test-net" }, boxes...).reply(t), api.ErrAgentInvalid},
		{"a missing wrap", short.reply(t), api.ErrAgentInvalid},
		{"a record from the future", grantData(t, f.key, id, 1, issued+3600, nil, nil, boxes...).reply(t), api.ErrAgentInvalid},
		{"a holder that is no node's box", grantData(t, f.key, id, 1, issued, nil, nil, boxes[0], boxes[1], boxes[2], [32]byte(stray.PublicKey().Bytes())).reply(t), api.ErrAgentTrust},
		{"a node that does not host the agent", grantData(t, f.key, id, 1, issued, nil, nil, boxes[0], testBox(t, outsider)).reply(t), api.ErrAgentTrust},
		{"nothing", nil, api.ErrAgentInvalid},
	} {
		if _, err := h.Data(ctx, id, release, c.reply); !errors.Is(err, c.want) {
			t.Fatal("took", c.why, err)
		}
		unchanged(c.why, nil, nil)
		if v := dataView(t, h, a.Id); v.DataEpoch != 0 || v.DataHolders != 0 || v.DataTold != 0 || v.DataNodes != 4 {
			t.Fatal("shown after", c.why, v.DataEpoch, v.DataHolders, v.DataTold, v.DataNodes)
		}
	}
	// A node that leaves the signed list after the plan is not given the key.
	h.net.nodes = slices.DeleteFunc(slices.Clone(list), func(c p2p.Contact) bool { return bytes.Equal(c.PublicKey, hosting[3].key) })
	if _, err := h.Data(ctx, id, release, good.reply(t)); !errors.Is(err, api.ErrAgentTrust) {
		t.Fatal("took a record for a node that left the list:", err)
	}
	h.net.nodes = list
	unchanged("a node left the list", nil, nil)

	// The good answer reaches every hosting node, each with its own wrap.
	v, err := h.Data(ctx, id, release, good.reply(t))
	if err != nil {
		t.Fatal("data", err)
	}
	if v.DataEpoch != 1 || v.DataHolders != 4 || v.DataTold != 4 || v.DataNodes != 4 || rpc.CheckAgent(v) != nil {
		t.Fatal("after data", v.DataEpoch, v.DataHolders, v.DataTold, v.DataNodes)
	}
	told := map[*testNode][]byte{}
	for _, n := range hosting {
		m, ok := storedData(t, n)
		if !ok || !bytes.Equal(m.Signed, good.signed) {
			t.Fatal("a node was not told")
		}
		key, err := agentdata.Unwrap(n.id, placeNetwork, good.record, good.digest, m.Wrap)
		if err != nil || !key.Equal(good.secret) {
			t.Fatal("a node cannot open its wrap", err)
		}
		told[n] = good.signed
	}
	if outsider.place(t) != nil {
		t.Fatal("a node that does not host the agent got a place")
	}
	unchanged("data", good.reply(t), told)
	// The same answer, an older one, opening twice: nothing changes.
	if _, err := h.Data(ctx, id, release, good.reply(t)); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("took the same answer twice:", err)
	}
	if _, err := h.Data(ctx, id, release, grantData(t, f.key, id, 1, issued-1, nil, nil, boxes...).reply(t)); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("took an older answer:", err)
	}
	if _, err := h.PlanData(ctx, id, release, true); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("planned to open what is open:", err)
	}
	unchanged("refused repeats", good.reply(t), told)

	// After a restart the daemon still shows who holds the key, and tells
	// the nodes again without being asked. The reopened daemon reaches the
	// nodes through a switch that can hold back one node's records.
	h.Close()
	var drop atomic.Bool
	reach := agentNet{nodes: list, place: func(ctx context.Context, node p2p.Contact, op uint8, body []byte) (uint8, []byte, error) {
		if op == placeData && drop.Load() && bytes.Equal(node.PublicKey, hosting[0].key) {
			return placeBusy, nil, nil
		}
		return inner(ctx, node, op, body)
	}}
	s, err := newAgentHost(ctx, f.profile, reach, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal("reopen", err)
	}
	h2 := s.(*agentHost)
	h2.exe, h2.free = "/usr/bin/false", h.free
	t.Cleanup(h2.Close)
	if v := dataView(t, h2, a.Id); v.DataEpoch != 1 || v.DataHolders != 4 || v.DataTold != 0 || v.DataNodes != 4 {
		t.Fatal("after a restart", v.DataEpoch, v.DataHolders, v.DataTold, v.DataNodes)
	}
	waitFor(t, "the nodes told again after a restart", func() bool { return dataView(t, h2, a.Id).DataTold == 4 })
	if _, err := h2.Data(ctx, id, release, grantData(t, f.key, id, 1, issued-1, nil, nil, boxes...).reply(t)); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("took an older answer after a restart:", err)
	}

	// Taking the key back is the next epoch and names nobody. A node that
	// is off keeps its wrap until it is reached.
	plan, err = h2.PlanData(ctx, id, release, false)
	if err != nil || plan.Epoch != 2 || plan.Holders != "-" {
		t.Fatal("take-back plan", plan, err)
	}
	back := grantData(t, f.key, id, 2, int64(plan.IssuedUnix), nil, nil)
	off := hosting[2]
	off.off = true
	v, err = h2.Data(ctx, id, release, back.reply(t))
	if err != nil || v.DataEpoch != 2 || v.DataHolders != 0 || v.DataTold != 3 || v.DataNodes != 4 {
		t.Fatal("take-back", err, v.GetDataEpoch(), v.GetDataHolders(), v.GetDataTold())
	}
	for _, n := range hosting {
		m, _ := storedData(t, n)
		if n == off {
			if !bytes.Equal(m.Signed, good.signed) || len(m.Wrap) == 0 {
				t.Fatal("the node that was off changed")
			}
			continue
		}
		if !bytes.Equal(m.Signed, back.signed) || len(m.Wrap) != 0 {
			t.Fatal("a node kept its wrap after the take-back")
		}
	}
	off.off = false
	h2.mu.Lock()
	ha := h2.agents[id]
	h2.mu.Unlock()
	h2.tellData(ctx, ha)
	if m, _ := storedData(t, off); !bytes.Equal(m.Signed, back.signed) || len(m.Wrap) != 0 {
		t.Fatal("the node that came back still holds the key")
	}
	if v := dataView(t, h2, a.Id); v.DataTold != 4 {
		t.Fatal("told", v.DataTold)
	}
	if _, err := h2.PlanData(ctx, id, release, false); !errors.Is(err, api.ErrAgentState) {
		t.Fatal("planned to take back twice:", err)
	}

	// Opened again: a node that misses the record is told by the loop.
	plan, err = h2.PlanData(ctx, id, release, true)
	if err != nil || plan.Epoch != 3 || plan.Holders != agentdata.HolderArg(boxes) {
		t.Fatal("open again", plan, err)
	}
	reopen := grantData(t, f.key, id, 3, int64(plan.IssuedUnix), nil, nil, boxes...)
	drop.Store(true)
	if v, err := h2.Data(ctx, id, release, reopen.reply(t)); err != nil || v.DataEpoch != 3 || v.DataHolders != 4 || v.DataTold != 3 {
		t.Fatal("open again", err, v.GetDataTold())
	}
	drop.Store(false)
	h2.runs.Go(func() { h2.dataLoop(10*time.Millisecond, 50*time.Millisecond) })
	waitFor(t, "the loop tells the node that missed it", func() bool { return dataView(t, h2, a.Id).DataTold == 4 })
	m, _ := storedData(t, hosting[0])
	if key, err := agentdata.Unwrap(hosting[0].id, placeNetwork, reopen.record, reopen.digest, m.Wrap); err != nil || !key.Equal(reopen.secret) {
		t.Fatal("the late node has no key", err)
	}
}
