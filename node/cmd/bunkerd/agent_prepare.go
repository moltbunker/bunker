//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/sitebuild"
	"bunker.local/node/internal/wasmapp"
	"google.golang.org/protobuf/proto"
)

// Prepare creates the private provider profiles and the record that the owner
// signs. Repeating the same request returns the same draft.
func (h *agentHost) Prepare(ctx context.Context, req *v1.PrepareAgentRequest) (*v1.Agent, []byte, error) {
	if h.net.payments != nil && req.Placement != v1.PrepareAgentRequest_PLACEMENT_NODES {
		return nil, nil, api.ErrAgentNodes
	}
	select {
	case h.creating <- struct{}{}:
		defer func() { <-h.creating }()
	case <-ctx.Done():
		return nil, nil, api.ErrAgentBusy
	}
	body := proto.Clone(req).(*v1.PrepareAgentRequest)
	body.Header = nil
	raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(body)
	if err != nil {
		return nil, nil, api.ErrAgentInvalid
	}
	request := fleetHex(sha256.Sum256(raw))
	id := agentID(h.root, req.Owner, req.Header.RequestId)
	h.mu.Lock()
	old, count, closed := h.agents[id], len(h.agents), h.closed
	draft := old != nil && !old.signed
	var spare uint64
	for _, a := range h.agents {
		spare = max(spare, a.worst)
	}
	h.mu.Unlock()
	if closed {
		return nil, nil, api.ErrAgentState
	}
	if old != nil {
		if old.record.Request != request || !draft || time.Now().Unix() >= old.record.Expires {
			return nil, nil, api.ErrAgentState
		}
		return h.show(old), bytes.Clone(old.record.Payload), nil
	}
	if count >= rpc.MaxAgents {
		return nil, nil, api.ErrAgentFull
	}
	r, data, err := agentRelease(ctx, req, id)
	if err != nil {
		return nil, nil, api.ErrAgentInvalid
	}
	// An agent that fits no clone budget is too large, however much is free.
	if _, ok := clonePreset(r); !ok {
		return nil, nil, api.ErrAgentTooLarge
	}
	// An agent on nodes takes no memory here. Each node decides for itself.
	if req.Placement == v1.PrepareAgentRequest_PLACEMENT_HERE {
		if err := h.room(ctx, max(spare, cloneWorst(r))); err != nil {
			return nil, nil, err
		}
	}
	dir := agentDir(h.root, id)
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		// An earlier attempt stopped before it had a record. Nobody was ever
		// asked to sign it. A folder that does have one is never replaced.
		if _, err := os.Lstat(filepath.Join(dir, agentRecordFile)); !errors.Is(err, fs.ErrNotExist) || removeAgent(h.root, dir) != nil {
			return nil, nil, errWasmProfile
		}
	}
	a, err := h.draft(ctx, dir, req, request, id, r, data)
	if err != nil {
		_ = removeAgent(h.root, dir)
		return nil, nil, err
	}
	h.mu.Lock()
	h.agents[id] = a
	h.notifyLocked()
	h.mu.Unlock()
	return h.show(a), bytes.Clone(a.record.Payload), nil
}

// ExistingDeploymentTerms reviews the immutable release kept by this node.
// No new defaults, builds, permissions or time are added by resumption.
func (h *agentHost) ExistingDeploymentTerms(ctx context.Context, id, release [32]byte) (uint32, uint64, error) {
	seconds, memory, _, err := h.ExistingDeploymentDraft(ctx, id, release)
	return seconds, memory, err
}

func (h *agentHost) ExistingDeploymentDraft(ctx context.Context, id, release [32]byte) (uint32, uint64, []byte, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, nil, err
	}
	a, err := h.find(id, release)
	if err != nil {
		return 0, 0, nil, err
	}
	r, err := records.DecodeUnsigned[wasmapp.Release](a.record.Payload)
	if err != nil || r.Agent != id || r.Issued != a.record.Created || r.Expires != a.record.Expires ||
		fleetHex(r.Owner) != a.record.Owner || fleetHex(r.Component) != a.record.Component {
		return 0, 0, nil, api.ErrAgentState
	}
	raw, err := r.Payload(time.Now())
	if err != nil || sha256.Sum256(raw) != release || !bytes.Equal(raw, a.record.Payload) {
		return 0, 0, nil, api.ErrAgentState
	}
	memory, _ := r.Limits()
	return uint32(r.Expires - r.Issued), memory, raw, nil
}

// The caller pins both files by digest. The folder itself is not trusted, and
// the receipt only says what the build tested.
func agentRelease(ctx context.Context, req *v1.PrepareAgentRequest, id [32]byte) (wasmapp.Release, []byte, error) {
	memory := req.MemoryBytes
	if memory == 0 {
		memory = rpc.MinimalMemory
	}
	r := wasmapp.Release{Domain: "bunker/wasm-release", Version: 3, Network: "wasm", Generation: 1, Agent: id, Memory: memory,
		Owner: [32]byte(req.Owner), Component: [32]byte(req.Component), Receipt: [32]byte(req.Receipt), Probe: append([]byte{}, req.Input...)}
	raw, err := vmimage.ReadPinned(ctx, filepath.Join(req.BuildDir, "receipt.json"), r.Receipt, wasmapp.MaxReceiptBytes)
	if err != nil {
		return r, nil, err
	}
	receipt, err := wasmapp.ParseReceipt(raw)
	if err != nil || receipt.Component != fleetHex(r.Component) || receipt.Input != fleetHex(sha256.Sum256(r.Probe)) {
		return r, nil, errWasmProfile
	}
	r.Expected, _ = wasmapp.Digest(receipt.Expected)
	r.Routes = []string{receipt.Route}
	data, err := vmimage.ReadPinned(ctx, filepath.Join(req.BuildDir, "agent.wasm"), r.Component, artifacts.MaxSize)
	if err != nil {
		return r, nil, err
	}
	if receipt.Profile == sitebuild.Profile {
		if _, err := sitebuild.Inspect(ctx, receipt, data); err != nil {
			return r, nil, errWasmProfile
		}
	} else if websiteRelease(r) {
		return r, nil, errWasmProfile
	}
	r.Size = uint32(len(data))
	for part := range slices.Chunk(data, artifacts.PieceSize(r.Size)) {
		r.Chunks = append(r.Chunks, sha256.Sum256(part))
	}
	return r, data, r.CheckContent(data)
}

// Planned for one resting clone. Measured on a Mac: 13 MiB of physical
// memory and 23 MiB resident.
const cloneRest = 24 << 20

// cloneWorst is the most memory one clone of a release may take at a time:
// its one compile or one request at the full grant.
func cloneWorst(r wasmapp.Release) uint64 {
	memory, _ := r.Limits()
	need, _ := runtime.HostNeed(int(r.Size), memory)
	return need + wasmHoldMemory
}

// room refuses a new agent unless the computer can hold three more resting
// clones and still has spare for the hungriest clone, old or new, to reach
// its limit. Nothing is set aside: every clone checks again before it works.
func (h *agentHost) room(ctx context.Context, spare uint64) error {
	free, ok := h.free(ctx)
	if !ok {
		return api.ErrAgentBusy
	}
	if free < scheduler.ControlMemoryBytes+3*cloneRest || free-scheduler.ControlMemoryBytes-3*cloneRest < spare {
		return api.ErrAgentFull
	}
	return nil
}

// clonePreset picks the smallest managed budget in which one clone can keep,
// compile and run this release.
func clonePreset(r wasmapp.Release) (string, bool) {
	memory, _ := r.Limits()
	needMemory, needDisk := runtime.HostNeed(int(r.Size), memory)
	needMemory += wasmHoldMemory
	needDisk += wasmCacheQuota(r.Size)
	for _, name := range []string{"standard", "expanded"} {
		if limits, _ := profile.PresetLimits(name); limits.MemoryBytes >= needMemory && limits.StorageBytes >= needDisk {
			return name, true
		}
	}
	return "", false
}

func (h *agentHost) draft(ctx context.Context, dir string, req *v1.PrepareAgentRequest, request string, id [32]byte, r wasmapp.Release, data []byte) (*hostedAgent, error) {
	preset, ok := clonePreset(r)
	if !ok {
		return nil, api.ErrAgentTooLarge
	}
	now := time.Now()
	r.Issued, r.Expires = now.Unix(), now.Unix()+int64(req.Seconds)
	var keys fleetKeys
	var endpoints [6]string
	var place *fleetPlace
	var err error
	if req.Placement == v1.PrepareAgentRequest_PLACEMENT_NODES {
		if keys, endpoints, err = h.initPlaced(ctx, dir, id, &r); err != nil {
			return nil, err
		}
		if place, err = readPlacement(dir); err != nil || place == nil {
			return nil, errWasmProfile
		}
	} else {
		if keys, err = initFleet(ctx, dir, preset); err != nil {
			return nil, err
		}
		if endpoints, err = h.endpoints(ctx); err != nil {
			return nil, err
		}
		for i := range r.Providers {
			r.Providers[i], _ = wasmapp.Digest(keys.Providers[i])
			r.Endpoints[i] = endpoints[i]
			spare, _ := wasmapp.Digest(keys.Spares[i])
			r.Spares = append(r.Spares, wasmapp.Spare{Slot: uint64(i + 1), Key: spare, Endpoint: endpoints[i+3]})
		}
	}
	if !keys.valid(fleetHex(r.Owner)) {
		return nil, errWasmProfile
	}
	payload, err := r.Payload(now)
	if err != nil {
		return nil, api.ErrAgentInvalid
	}
	release := sha256.Sum256(payload)
	a := &hostedAgent{dir: dir, keys: keys, place: place, id: id, release: release, worst: cloneWorst(r), change: make(chan struct{}, 1), record: agentRecord{
		Version: 1, ID: fleetHex(id), Name: req.Name, Request: request, Owner: fleetHex(r.Owner), Component: fleetHex(r.Component),
		Release: fleetHex(release), Payload: payload, Endpoints: endpoints, Routes: r.Routes, Created: r.Issued, Expires: r.Expires, Source: req.Source,
	}}
	if !a.configureWebsite(r) {
		return nil, api.ErrAgentInvalid
	}
	raw, err := json.Marshal(a.record)
	if err != nil || len(raw) > maxAgentRecord {
		return nil, errWasmProfile
	}
	if err := saveFleetFile(ctx, dir, "agent.wasm", data); err != nil {
		return nil, err
	}
	return a, saveFleetFile(ctx, dir, agentRecordFile, raw)
}

// A stopped agent doesn't hold its ports, so the system can offer them again.
// Never give two agents the same address.
func (h *agentHost) endpoints(ctx context.Context) ([6]string, error) {
	used := map[string]bool{}
	h.mu.Lock()
	for _, a := range h.agents {
		if time.Now().Unix() < a.record.Expires {
			for _, e := range a.record.Endpoints {
				used[e] = true
			}
		}
	}
	h.mu.Unlock()
	var out [6]string
	found := 0
	for range 64 {
		var config net.ListenConfig
		l, err := config.Listen(ctx, "tcp4", "127.0.0.1:0")
		if err != nil {
			return out, errWasmReplica
		}
		defer l.Close() // hold every candidate until all six are known
		port := l.Addr().(*net.TCPAddr).Port
		addr := fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", port)
		if port < 1024 || used[addr] {
			continue
		}
		out[found] = addr
		if found++; found == len(out) {
			return out, nil
		}
	}
	return out, errWasmReplica
}

// loadAgent reads one agent folder at startup, including an expired one.
func loadAgent(dir string) (*hostedAgent, error) {
	if !privatefs.RuntimeDir(dir) {
		return nil, errWasmProfile
	}
	raw, err := readFleetFile(dir, agentRecordFile, maxAgentRecord)
	if err != nil {
		return nil, err
	}
	a := &hostedAgent{dir: dir, change: make(chan struct{}, 1)}
	if json.Unmarshal(raw, &a.record) != nil {
		return nil, errWasmProfile
	}
	r := &a.record
	canonical, err := json.Marshal(r)
	var okID, okRelease bool
	a.id, okID = wasmapp.Digest(r.ID)
	a.release, okRelease = wasmapp.Digest(r.Release)
	if err != nil || !bytes.Equal(canonical, raw) || r.Version != 1 || !okID || !okRelease || sha256.Sum256(r.Payload) != a.release ||
		agentDir(filepath.Dir(dir), a.id) != dir || pinBytes(r.Owner) == nil || pinBytes(r.Component) == nil {
		return nil, errWasmProfile
	}
	members, err := readFleetFile(dir, "members.json", 1024)
	if err != nil || json.Unmarshal(members, &a.keys) != nil || !a.keys.valid(r.Owner) {
		return nil, errWasmProfile
	}
	if a.place, err = readPlacement(dir); err != nil {
		return nil, errWasmProfile
	}
	if a.data, err = loadAgentData(dir, [32]byte(pinBytes(r.Owner)), a.id); err != nil {
		return nil, errWasmProfile
	}
	// A missing or damaged note only means that nothing is followed.
	if raw, err := readFleetFile(dir, agentFollowFile, 4096); err == nil {
		var f agentFollow
		if json.Unmarshal(raw, &f) == nil && rpc.ValidAgentFollow(r.Source, f.Follow, f.Update, f.Built) {
			a.follow = f
		}
	}
	if release, err := records.DecodeUnsigned[wasmapp.Release](r.Payload); err == nil {
		a.worst = cloneWorst(release)
		if !a.configureWebsite(release) {
			return nil, errWasmProfile
		}
	}
	if rpc.CheckAgent(a.view()) != nil {
		return nil, errWasmProfile
	}
	if _, err := os.Lstat(filepath.Join(dir, "pins")); errors.Is(err, fs.ErrNotExist) {
		// Enrollment commits with the pins. Drop what a crash left before it,
		// so that the owner's signature can be stored again.
		if err := os.Remove(filepath.Join(dir, "release.hex")); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, errWasmProfile
		}
		return a, nil
	}
	a.signed = true
	if f, err := readFleet(dir); err == nil && f.pin == a.release && f.approval() != nil {
		a.activation = f.activation[:]
	}
	return a, nil
}

func readSignedRelease(dir string) ([]byte, error) {
	raw, err := readFleetFile(dir, "release.hex", wasmapp.MaxReleaseBytes*2)
	if err != nil {
		return nil, err
	}
	signed, err := identity.DecodeApproval(raw)
	if err != nil {
		return nil, errWasmProfile
	}
	return signed, nil
}

// enrollFleet stores the owner's signed release. The two pins are the commit
// marker. No partial setup can serve, and no existing file is overwritten.
func enrollFleet(ctx context.Context, dir, pin, owner string, signed []byte) error {
	if err := saveFleetFile(ctx, dir, "release.hex", []byte(hex.EncodeToString(signed))); err != nil {
		return err
	}
	if err := saveFleetFile(ctx, dir, "pins", []byte(owner+pin)); err != nil {
		_ = os.Remove(filepath.Join(dir, "release.hex"))
		return err
	}
	return nil
}
