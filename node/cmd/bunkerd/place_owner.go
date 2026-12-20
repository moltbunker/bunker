//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/wasmapp"
)

// tell sends one request to a node. The answer is that node's word.
func (n agentNet) tell(ctx context.Context, node placedNode, op uint8, message any) (uint8, []byte) {
	key, err := hex.DecodeString(node.Key)
	body, err2 := records.Canonical(message)
	if n.place == nil || err != nil || err2 != nil {
		return placeRefused, nil
	}
	call, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	status, reply, err := n.place(call, p2p.Contact{PublicKey: key, Addrs: node.Addrs}, op, body)
	if err != nil {
		return placeBusy, nil
	}
	return status, reply
}

// initPlaced makes the folder of an agent whose clones run on nodes. The
// two keys that ask the clones stay here. Every clone gets its own node
// from the signed list, and one more node keeps the three spares, so no
// machine ever runs two clones of this agent. The nodes are tried in an
// order that differs from agent to agent.
func (h *agentHost) initPlaced(ctx context.Context, dir string, id [32]byte, r *wasmapp.Release) (keys fleetKeys, endpoints [6]string, err error) {
	if h.net.place == nil || len(h.net.nodes) < 4 {
		return keys, endpoints, api.ErrAgentNodes
	}
	root, err := claimFleet(ctx, dir)
	if err != nil {
		return keys, endpoints, err
	}
	defer root.Close()
	if keys.Observer, err = newFleetMember(ctx, filepath.Join(dir, "observer"), ""); err != nil {
		return keys, endpoints, err
	}
	if keys.Reader, err = newFleetMember(ctx, filepath.Join(dir, "reader"), ""); err != nil {
		return keys, endpoints, err
	}
	nodes := slices.Clone(h.net.nodes)
	rank := func(c p2p.Contact) []byte {
		sum := sha256.Sum256(append(slices.Clone(id[:]), c.PublicKey...))
		return sum[:]
	}
	slices.SortFunc(nodes, func(a, b p2p.Contact) int { return bytes.Compare(rank(a), rank(b)) })
	ask := askMessage{Owner: r.Owner, Agent: id, Memory: r.Memory, Size: r.Size, Until: r.Expires, Paid: h.net.payments != nil}
	ask.Reader, _ = wasmapp.Digest(keys.Reader)
	ask.Observer, _ = wasmapp.Digest(keys.Observer)
	place := fleetPlace{Version: 1, Paid: ask.Paid}
	defer func() {
		if err != nil {
			h.net.all(ctx, place.Nodes, placeDrop, agentMessage{Agent: id})
		}
	}()
	// Turns 1 to 3 place a clone. Turn 4 places the spares.
	turn := uint64(1)
	for _, contact := range nodes {
		if turn > 4 || ctx.Err() != nil {
			break
		}
		q := ask
		if turn <= 3 {
			q.Primary = turn
		} else {
			q.Spares = []uint64{1, 2, 3}
		}
		node := placedNode{Key: hex.EncodeToString(contact.PublicKey), Addrs: contact.Addrs}
		status, reply := h.net.tell(ctx, node, placeAsk, q)
		offer, e := records.DecodeUnsigned[offerMessage](reply)
		if status != placeOK || e != nil || !offered(contact, q, offer) {
			h.log.Info("node took no clone", "node", node.Key[:16], "status", status)
			continue
		}
		node.Watch = fleetHex(offer.Watch)
		for _, c := range offer.Clones {
			i := c.Slot - 1
			if turn <= 3 {
				r.Providers[i], r.Endpoints[i] = c.Key, c.Endpoint
				keys.Providers[i], node.Slots[i], endpoints[i] = fleetHex(c.Key), rolePrimary, c.Endpoint
			} else {
				r.Spares = append(r.Spares, c)
				keys.Spares[i], node.Slots[i], endpoints[i+3] = fleetHex(c.Key), roleSpare, c.Endpoint
			}
		}
		place.Nodes = append(place.Nodes, node)
		turn++
	}
	if turn <= 4 {
		return keys, endpoints, api.ErrAgentNodes
	}
	members, err := json.Marshal(keys)
	spread, err2 := json.Marshal(place)
	if err != nil || err2 != nil || !keys.valid(fleetHex(r.Owner)) || !place.valid() {
		return keys, endpoints, errWasmProfile
	}
	if err = saveFleetFile(ctx, dir, "members.json", members); err != nil {
		return keys, endpoints, err
	}
	if err = saveFleetFile(ctx, dir, placementFile, spread); err != nil {
		return keys, endpoints, err
	}
	return keys, endpoints, root.Close()
}

// offered checks that a node answered what it was asked, and that its
// clones listen on that node's own listed address and nowhere else.
func offered(node p2p.Contact, q askMessage, offer offerMessage) bool {
	want := q.Spares
	if q.Primary != 0 {
		want = []uint64{q.Primary}
	}
	if len(offer.Clones) != len(want) || !records.ValidIssuer(offer.Watch[:]) {
		return false
	}
	for i, c := range offer.Clones {
		here := false
		for _, addr := range node.Addrs {
			if parts := strings.Split(addr, "/"); len(parts) > 2 && strings.HasPrefix(c.Endpoint, "/ip4/"+parts[2]+"/tcp/") {
				here = true
			}
		}
		if c.Slot != want[i] || !here || !records.ValidIssuer(c.Key[:]) {
			return false
		}
	}
	return true
}

// all tells every node the same thing, the ones that keep spares first, and
// reports whether each of them agreed. A spare must not take the place of a
// clone that was just told to stop.
func (n agentNet) all(ctx context.Context, nodes []placedNode, op uint8, message any) bool {
	ordered := slices.Clone(nodes)
	slices.SortStableFunc(ordered, func(a, b placedNode) int {
		spare := func(n placedNode) int {
			if slices.Contains(n.Slots[:], roleSpare) {
				return 0
			}
			return 1
		}
		return spare(a) - spare(b)
	})
	ok := true
	for _, node := range ordered {
		status, _ := n.tell(ctx, node, op, message)
		ok = ok && status == placeOK
	}
	return ok
}

// deliver takes the owner's signed release, the program and later the
// activation to the nodes of an agent. It asks again until each node has
// them, so a node that was off gets them when it is back. Every request is
// safe to repeat: a node that has a record says so and keeps it.
func (h *agentHost) deliver(ctx context.Context, run *agentRun) {
	fleet := run.fleet
	nodes := fleet.place.Nodes
	signed, err := readSignedRelease(fleet.dir)
	if err != nil {
		return
	}
	var watchers [][32]byte
	for _, node := range nodes {
		key, _ := wasmapp.Digest(node.Watch)
		watchers = append(watchers, key)
	}
	// Each host omits itself, leaving three host watchers and the
	// optional set of three independent checkers.
	watchers = append(watchers, h.net.checkers...)
	enrolled, activated := make([]bool, len(nodes)), make([]bool, len(nodes))
	for {
		proof := fleet.approval()
		m := signedMessage{Agent: fleet.r.Agent, Release: fleet.pin, Signed: proof}
		if proof != nil && fleet.place.Paid {
			term, err := readPaidTerm(fleet.dir, fleet.pin, fleet.activation, fleet.r.Expires)
			if err != nil || term.Until <= time.Now().Unix() {
				proof = nil
			} else {
				m.Term = &term
			}
		}
		left := false
		for i, node := range nodes {
			if !enrolled[i] {
				enrolled[i] = h.enrollNode(ctx, node, fleet, signed, watchers)
			}
			if enrolled[i] && !activated[i] && proof != nil {
				status, _ := h.net.tell(ctx, node, placeActivate, m)
				activated[i] = status == placeOK
			}
			left = left || !activated[i]
		}
		if !left && !fleet.place.Paid {
			return
		}
		var retry <-chan time.Time
		if left {
			retry = time.After(3 * time.Second)
		}
		select {
		case <-ctx.Done():
			return
		case <-run.paidWake:
			// A new paid ceiling must reach every primary and spare.
			clear(activated)
		case <-retry:
		}
	}
}

func (h *agentHost) enrollNode(ctx context.Context, node placedNode, fleet *fleetSupervisor, signed []byte, watchers [][32]byte) bool {
	status, reply := h.net.tell(ctx, node, placeEnroll, enrollMessage{Agent: fleet.r.Agent, Release: fleet.pin, Signed: signed, Watchers: watchers})
	progress, err := records.DecodeUnsigned[progressMessage](reply)
	if status != placeOK || err != nil {
		return false
	}
	if !progress.Need {
		return true
	}
	program, err := readFleetFile(fleet.dir, "agent.wasm", artifacts.MaxSize)
	if err != nil {
		return false
	}
	for parts := 0; progress.Need && parts <= len(program)/placeChunk+1; parts++ {
		at := int(progress.Next) * placeChunk
		if at >= len(program) {
			return false
		}
		sent := progress.Next
		status, reply = h.net.tell(ctx, node, placePiece, pieceMessage{Agent: fleet.r.Agent, Index: sent, Data: program[at:min(at+placeChunk, len(program))]})
		// A node that does not move on is not sent the same part again
		// in this round.
		if progress, err = records.DecodeUnsigned[progressMessage](reply); status != placeOK || err != nil || (progress.Need && progress.Next != sent+1) {
			return false
		}
	}
	return !progress.Need
}
