//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"bunker.local/node/internal/agentdata"
	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

// The signer's newest answer about an agent's data key is kept beside the
// agent's record, which is never rewritten.
const agentDataFile = "data.cbor"

// The signer refuses a request older than this, so a record dated further
// ahead was not made by it now.
const agentDataSkew = 300

// agentData is the owner's newest record of who holds an agent's data key:
// the signed record and one wrapped key for each holder. This daemon can
// open none of them.
type agentData struct {
	record agentdata.Record
	signed []byte
	wraps  [][]byte
	// The nodes that confirmed this record since the daemon started, by
	// node key. The host lock guards it.
	told map[string]bool
}

func readAgentData(reply []byte, owner, agent [32]byte) (*agentData, error) {
	signed, wraps, err := agentdata.Split(reply)
	if err != nil {
		return nil, err
	}
	r, _, err := agentdata.Verify(signed, owner)
	if err != nil || r.Agent != agent || r.Network != placeNetwork || len(wraps) != len(r.Holders) {
		return nil, agentdata.ErrRecord
	}
	return &agentData{record: r, signed: signed, wraps: wraps, told: map[string]bool{}}, nil
}

// loadAgentData returns nil for an agent whose owner never signed a record.
func loadAgentData(dir string, owner, agent [32]byte) (*agentData, error) {
	if _, err := os.Lstat(filepath.Join(dir, agentDataFile)); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	raw, err := readFleetFile(dir, agentDataFile, agentdata.MaxReply)
	if err != nil {
		return nil, err
	}
	return readAgentData(raw, owner, agent)
}

// boxes asks every node of an agent for its encryption key. This is the
// trusted-node rule: a key is sealed only to a node that is on the signed
// list of hosting nodes now and that signed its box with the listed key.
func (h *agentHost) boxes(ctx context.Context, a *hostedAgent) ([][32]byte, error) {
	var out [][32]byte
	for _, node := range a.place.Nodes {
		key, err := hex.DecodeString(node.Key)
		if err != nil || !slices.ContainsFunc(h.net.nodes, func(c p2p.Contact) bool { return bytes.Equal(c.PublicKey, key) }) {
			return nil, api.ErrAgentTrust
		}
		status, reply := h.net.tell(ctx, node, placeBox, agentMessage{Agent: a.id})
		if status != placeOK {
			return nil, api.ErrAgentNode
		}
		box, err := peer.VerifyBox(reply, placeNetwork, key)
		if err != nil || slices.Contains(out, box) {
			return nil, api.ErrAgentTrust
		}
		out = append(out, box)
	}
	return out, nil
}

// PlanData says what the owner's signer is asked for. Letting the agent
// open its data names the box of every node that hosts it. Taking the key
// back names nobody. Either way the record starts a new epoch, so data
// saved afterwards is sealed to a key the earlier holders never had.
func (h *agentHost) PlanData(ctx context.Context, agent, release [32]byte, open bool) (*v1.AgentDataPlan, error) {
	a, err := h.find(agent, release)
	if err != nil {
		return nil, err
	}
	if err := h.claim(ctx, a); err != nil {
		return nil, err
	}
	defer func() { <-a.change }()
	if a.place == nil {
		return nil, api.ErrAgentLocal
	}
	h.mu.Lock()
	signed, have := a.signed, a.data
	h.mu.Unlock()
	now := time.Now().Unix()
	if !signed || now >= a.record.Expires {
		return nil, api.ErrAgentState
	}
	plan := &v1.AgentDataPlan{Network: placeNetwork, Epoch: 1, IssuedUnix: uint64(now), Holders: "-"}
	held := false
	if have != nil {
		plan.Epoch, held = have.record.Epoch+1, len(have.record.Holders) != 0
	}
	if open == held {
		return nil, api.ErrAgentState // nothing to give, or nothing to take back
	}
	if open {
		boxes, err := h.boxes(ctx, a)
		if err != nil {
			return nil, err
		}
		plan.Holders = agentdata.HolderArg(boxes)
	}
	return plan, nil
}

// Data takes the signer's answer. The owner's signature decides. This
// daemon still applies the trusted-node rule a second time, to the record
// that was really signed, before any node is told.
func (h *agentHost) Data(ctx context.Context, agent, release [32]byte, approval []byte) (*v1.Agent, error) {
	a, err := h.find(agent, release)
	if err != nil {
		return nil, err
	}
	if err := h.claim(ctx, a); err != nil {
		return nil, err
	}
	defer func() { <-a.change }()
	if a.place == nil {
		return nil, api.ErrAgentLocal
	}
	h.mu.Lock()
	signed, have := a.signed, a.data
	h.mu.Unlock()
	now := time.Now().Unix()
	if !signed || now >= a.record.Expires {
		return nil, api.ErrAgentState
	}
	next, err := readAgentData(approval, [32]byte(pinBytes(a.record.Owner)), a.id)
	if err != nil || next.record.Issued > now+agentDataSkew {
		return nil, api.ErrAgentInvalid
	}
	if have != nil && !agentdata.Newer(have.record, next.record) {
		return nil, api.ErrAgentState
	}
	if len(next.record.Holders) != 0 {
		boxes, err := h.boxes(ctx, a)
		if err != nil {
			return nil, err
		}
		for _, holder := range next.record.Holders {
			if !slices.Contains(boxes, holder) {
				return nil, api.ErrAgentTrust
			}
		}
	}
	if err := replaceFleetFile(ctx, a.dir, agentDataFile, approval); err != nil {
		return nil, errWasmProfile
	}
	h.mu.Lock()
	a.data = next
	h.notifyLocked()
	h.mu.Unlock()
	h.tellData(ctx, a)
	return h.show(a), nil
}

// tellData takes the newest record to the nodes that have not confirmed
// it. A node the record names gets its own wrapped key. Every request is
// safe to repeat.
func (h *agentHost) tellData(ctx context.Context, a *hostedAgent) {
	h.mu.Lock()
	d := a.data
	var todo []placedNode
	if d != nil && a.place != nil {
		for _, node := range a.place.Nodes {
			if !d.told[node.Key] {
				todo = append(todo, node)
			}
		}
	}
	h.mu.Unlock()
	for _, node := range todo {
		m := dataMessage{Agent: a.id, Signed: d.signed, Wrap: []byte{}}
		if len(d.record.Holders) != 0 {
			key, _ := hex.DecodeString(node.Key)
			status, reply := h.net.tell(ctx, node, placeBox, agentMessage{Agent: a.id})
			box, err := peer.VerifyBox(reply, placeNetwork, key)
			if status != placeOK || err != nil {
				continue
			}
			if i := d.record.Holder(box); i >= 0 {
				m.Wrap = d.wraps[i]
			}
		}
		if status, _ := h.net.tell(ctx, node, placeData, m); status == placeOK {
			h.mu.Lock()
			if a.data == d {
				d.told[node.Key] = true
				h.notifyLocked()
			}
			h.mu.Unlock()
		}
	}
}

// dataLoop keeps telling the nodes that were off. A node that comes back
// learns that the key was taken back as soon as this daemon reaches it.
func (h *agentHost) dataLoop(first, every time.Duration) {
	wait := time.NewTimer(first)
	defer wait.Stop()
	for {
		select {
		case <-h.life.Done():
			return
		case <-wait.C:
		}
		now := time.Now().Unix()
		h.mu.Lock()
		var behind []*hostedAgent
		for _, a := range h.agents {
			if a.data != nil && a.place != nil && now < a.record.Expires && len(a.data.told) < len(a.place.Nodes) {
				behind = append(behind, a)
			}
		}
		h.mu.Unlock()
		for _, a := range behind {
			h.tellData(h.life, a)
		}
		wait.Reset(every)
	}
}
