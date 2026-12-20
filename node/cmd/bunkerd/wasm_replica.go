//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/observe"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/wasmapp"
)

// Only the locally provisioned daemon can opt in. Never take a native
// executable, scheduler limits or path from a release or network request.
func init() {
	if wasmPinned() {
		openAgents = newAgentHost
		openPlaces = func(ctx context.Context, profile, listen string, id *peer.Identity, log *slog.Logger) (placeSession, error) {
			return newPlaceHost(ctx, profile, listen, id, log)
		}
		configureWasm = func(o *wasmOptions) { o.open, o.allowance = o.prepare, o.startAllowance }
	}
}

const (
	wasmCacheBytes = 32 << 20
	wasmHoldMemory = 64 << 20
)

// The cache holds one program, with room to repair a damaged copy.
func wasmCacheQuota(size uint32) uint64 { return max(wasmCacheBytes, uint64(size)+1<<20) }

type wasmReplica struct {
	id                   *peer.Identity
	db                   *storage.Store
	capacity             *scheduler.Scheduler
	hold                 *scheduler.Reservation
	cache                *artifacts.Store
	runner               *runtime.LocalRunner
	dir                  string
	paidDir              string
	granted              wasmapp.Release
	pin                  release.Pin
	approval, seed, data []byte
	activation           [32]byte
	invited              []ed25519.PublicKey
	index                int
	endpoint             string
	ready                atomic.Bool
	calls                sync.RWMutex
	invoke               sync.Mutex
	life                 context.Context
	stop                 context.CancelFunc
	origin               time.Duration
	budget               time.Duration
}

// A large program needs longer to arrive and compile than the usual start
// allows. Only a release that verifies against both pins extends the limit.
func (o *wasmOptions) startAllowance() time.Duration {
	var owner, pin [32]byte
	if !readerDigest(o.owner, &owner) || !readerDigest(o.pin, &pin) {
		return 0
	}
	raw, err := wasmapp.ReadApproval(o.approval, wasmapp.MaxReleaseBytes)
	if err != nil {
		return 0
	}
	r, err := wasmapp.VerifyRelease(raw, owner, pin, time.Now())
	if err != nil {
		return 0
	}
	return runtime.StartAllowance(int(r.Size))
}

func (o *wasmOptions) prepare(life, ctx context.Context, dir string, id *peer.Identity, db *storage.Store, capacity *scheduler.Scheduler, cfg *p2p.Config) (wasmSession, error) {
	var owner, releasePin [32]byte
	if !readerDigest(o.owner, &owner) || !readerDigest(o.pin, &releasePin) {
		return nil, errWasmProfile
	}
	raw, err := wasmapp.ReadApproval(o.approval, wasmapp.MaxReleaseBytes)
	if err != nil {
		return nil, errWasmProfile
	}
	origin, ok := monitor.ContinuousTime()
	now := time.Now()
	r, err := wasmapp.VerifyRelease(raw, owner, releasePin, now)
	if !ok || err != nil {
		return nil, errWasmProfile
	}
	activation, err := r.Activation(now)
	if err != nil {
		return nil, errWasmProfile
	}
	pub := [32]byte(id.Public())
	index := slices.Index(r.Providers[:], pub)
	if o.standby != "" {
		proof, e := wasmapp.ReadApproval(o.standby, wasmapp.MaxActivationBytes)
		if index >= 0 || o.seed != "" || e != nil || r.VerifyActivation(proof, sha256.Sum256(activation), now) != nil {
			return nil, errWasmProfile
		}
		for _, spare := range r.Spares {
			if spare.Key == pub && spare.Endpoint == cfg.Listen[0] {
				index = int(spare.Slot) - 1
			}
		}
		if index < 0 {
			return nil, errWasmProfile
		}
	} else if index < 0 || r.Endpoints[index] != cfg.Listen[0] || index != 0 && o.seed != "" {
		return nil, errWasmProfile
	}
	runner, err := wasmRunner(ctx, dir)
	if errors.Is(err, errWasmSandbox) {
		return nil, err
	}
	if err != nil {
		return nil, errWasmProfile
	}
	pin := release.Pin{Network: r.Network, Owner: r.Owner, Agent: r.Agent, Generation: r.Generation, Digest: releasePin}
	if db.CheckWasmCandidate(ctx, pin, r.Previous) != nil {
		return nil, errWasmProfile
	}
	w := &wasmReplica{id: id, db: db, dir: dir, capacity: capacity, index: index, granted: r, pin: pin, approval: raw,
		activation: sha256.Sum256(activation), invited: cfg.Invited, origin: origin, budget: time.Unix(r.Expires, 0).Sub(now),
		runner: runner, endpoint: cfg.Listen[0]}
	if o.managed {
		folder := filepath.Dir(o.approval)
		placement, err := readPlacement(folder)
		if err != nil {
			return nil, errWasmProfile
		}
		if placement != nil && placement.Paid {
			w.paidDir = folder
		}
	}
	if o.seed != "" {
		w.seed, err = vmimage.ReadPinned(ctx, o.seed, r.Component, int64(r.Size))
		if err != nil || r.CheckContent(w.seed) != nil {
			return nil, errWasmProfile
		}
	}
	if monitor.SampleOnce(ctx, dir, capacity) != nil {
		return nil, errCheckTelemetry
	}
	// The cache and traffic reservation persist. A second slot is required
	// for each isolated invocation and held until the child has been reaped.
	quota := wasmCacheQuota(r.Size)
	w.hold, err = capacity.Reserve(context.WithoutCancel(ctx), scheduler.Job{ID: "wasm-replica", MemoryBytes: wasmHoldMemory, StorageBytes: quota, TrafficBytesPerSecond: 1 << 20})
	if err != nil {
		return nil, errCheckCapacity
	}
	cache := filepath.Join(dir, "wasm-components")
	if err = os.Mkdir(cache, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		w.hold.Release()
		return nil, errWasmReplica
	}
	w.cache, err = artifacts.Open(ctx, cache, quota)
	if err != nil {
		w.hold.Release()
		return nil, errWasmReplica
	}
	w.life, w.stop = context.WithDeadline(life, time.Unix(r.Expires, 0))
	context.AfterFunc(w.life, w.hold.Release)
	cfg.Wasm, cfg.Artifacts = w, w
	return w, nil
}

func (w *wasmReplica) Drain() { w.ready.Store(false); w.stop() }
func (w *wasmReplica) Close() {
	w.Drain()
	w.calls.Lock()
	defer w.calls.Unlock()
	_ = w.cache.Close()
	w.hold.Release()
}

func (w *wasmReplica) live(ctx context.Context) bool {
	now, ok := monitor.ContinuousTime()
	wall := time.Now().Unix()
	return ok && now >= w.origin && now-w.origin < w.budget && wall >= w.granted.Issued && wall < w.granted.Expires && w.life.Err() == nil && ctx.Err() == nil
}

func (w *wasmReplica) valid(ctx context.Context) bool {
	return w.ready.Load() && w.live(ctx) && w.db.CheckRelease(ctx, w.pin) == nil
}

func (w *wasmReplica) canary(ctx context.Context, b []byte) error {
	r := w.granted
	if !w.live(ctx) || r.CheckContent(b) != nil {
		return errWasmReplica
	}
	call, cancel := context.WithDeadline(ctx, time.Unix(r.Expires, 0))
	defer cancel()
	memory, limit := r.Limits()
	reply, err := w.runner.RunWithin(call, w.capacity, memory, limit, b, r.Component, r.Routes[0], r.Probe)
	if err != nil || reply == nil || sha256.Sum256(reply) != r.Expected || !w.live(ctx) {
		return errWasmReplica
	}
	return nil
}

// Start only after binding the selected listener. Until publication every
// service, including chunk reads, refuses traffic. A cached restart never
// needs the original seed or a web backend.
func (w *wasmReplica) Stage(ctx context.Context, h *p2p.Host) error {
	return w.stageWithMonitor(ctx, h, func(active context.Context) <-chan struct{} {
		return monitor.Start(active, w.dir, w.capacity, slog.New(slog.DiscardHandler))
	})
}

func (w *wasmReplica) stageWithMonitor(ctx context.Context, h *p2p.Host, watch func(context.Context) <-chan struct{}) error {
	r := w.granted
	contact := h.Contact()
	if !bytes.Equal(contact.PublicKey, w.id.Public()) || !slices.Equal(contact.Addrs, []string{w.endpoint}) {
		return errWasmProfile
	}
	active, stop := context.WithCancel(ctx)
	done := watch(active)
	defer func() { stop(); <-done }()
	// One signed hash covers a piece. A piece arrives as transfer chunks
	// from a single member and counts only when the whole piece matches.
	piece := artifacts.PieceSize(r.Size)
	get := func(ctx context.Context, index uint32) ([]byte, error) {
		if index >= uint32(len(r.Chunks)) || !w.live(ctx) {
			return nil, errWasmReplica
		}
		start := int(index) * piece
		end := min(start+piece, int(r.Size))
		if w.seed != nil {
			return bytes.Clone(w.seed[start:end]), nil
		}
		for _, other := range wasmMembers(r) {
			key := other.Key
			if int(other.Slot)-1 == w.index || !w.invites(key[:]) {
				continue
			}
			from := p2p.Contact{PublicKey: key[:], Addrs: []string{other.Endpoint}}
			b := make([]byte, 0, end-start)
			for at := start; at < end; at += artifacts.ChunkSize {
				if !w.chargeChunk(ctx) {
					return nil, errWasmReplica
				}
				part, err := h.FetchChunk(ctx, from, w.pin.Digest, uint32(at/artifacts.ChunkSize))
				if err != nil || len(part) != min(artifacts.ChunkSize, end-at) {
					break
				}
				b = append(b, part...)
			}
			if len(b) == end-start && sha256.Sum256(b) == r.Chunks[index] {
				return b, nil
			}
		}
		return nil, errWasmReplica
	}
	if _, err := w.cache.Fetch(active, r.Component, r.Size, r.Chunks, get, w.canary); err != nil {
		return errWasmReplica
	}
	w.seed = nil
	b, err := w.cache.ReadRetained(active, r.Component, r.Size)
	if err != nil || !w.live(active) || w.db.StageWasm(active, w.approval, w.pin) != nil || !w.live(active) {
		return errWasmReplica
	}
	w.data = b
	w.ready.Store(true)
	return nil
}

// Keep primaries first, then the explicit alternates in signed slot order.
func wasmMembers(r wasmapp.Release) []wasmapp.Spare {
	members := make([]wasmapp.Spare, 0, len(r.Providers)+len(r.Spares))
	for i, k := range r.Providers {
		members = append(members, wasmapp.Spare{Slot: uint64(i + 1), Key: k, Endpoint: r.Endpoints[i]})
	}
	return append(members, r.Spares...)
}

func wasmChunk(data []byte, index uint32) []byte {
	start := int(index) * artifacts.ChunkSize
	return bytes.Clone(data[start:min(len(data), start+artifacts.ChunkSize)])
}

func (w *wasmReplica) chargeChunk(ctx context.Context) bool {
	for {
		err := w.hold.ConsumeTraffic(ctx, artifacts.ChunkSize+138)
		if !errors.Is(err, scheduler.ErrTraffic) {
			return err == nil
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(60 * time.Millisecond):
		}
	}
}

func (w *wasmReplica) MatchesWasm(network string, id *peer.Identity) bool {
	return network == w.pin.Network && id == w.id
}
func (w *wasmReplica) MatchesSource(network string, id *peer.Identity) bool {
	return w.MatchesWasm(network, id)
}
func (w *wasmReplica) invites(key []byte) bool {
	return slices.ContainsFunc(w.invited, func(k ed25519.PublicKey) bool { return bytes.Equal(key, k) })
}
func (w *wasmReplica) AllowsRecipient(key []byte, dialed string) bool {
	if len(key) != 32 || !w.ready.Load() || !w.invites(key) {
		return false
	}
	for _, other := range wasmMembers(w.granted) {
		if other.Key == [32]byte(key) {
			return int(other.Slot)-1 != w.index && (dialed == "" || dialed == other.Endpoint)
		}
	}
	return false
}
func (w *wasmReplica) Chunk(ctx context.Context, requester []byte, pin [32]byte, index uint32) ([]byte, error) {
	w.calls.RLock()
	defer w.calls.RUnlock()
	if pin != w.pin.Digest || uint64(index)*artifacts.ChunkSize >= uint64(len(w.data)) || !w.AllowsRecipient(requester, "") || !w.valid(ctx) || !w.chargeChunk(ctx) || !w.valid(ctx) {
		return nil, p2p.ErrDenied
	}
	return wasmChunk(w.data, index), nil
}

func (w *wasmReplica) WasmReady(ctx context.Context, requester []byte, pin [32]byte) ([]byte, error) {
	w.calls.RLock()
	defer w.calls.RUnlock()
	if pin != w.pin.Digest || !w.invites(requester) || !w.valid(ctx) || !w.invoke.TryLock() {
		return nil, p2p.ErrDenied
	}
	defer w.invoke.Unlock()
	if w.hold.ConsumeTraffic(ctx, 2048) != nil {
		return nil, p2p.ErrBusy
	}
	r := w.granted
	b, err := w.cache.ReadRetained(ctx, r.Component, r.Size)
	if err != nil || w.canary(ctx, b) != nil || !w.valid(ctx) {
		return nil, p2p.ErrDenied
	}
	return w.id.SignWasmReady(pin, r.Component, r.Size, time.Now().Unix(), r.Expires)
}

func (w *wasmReplica) WasmQuery(ctx context.Context, requester []byte, q p2p.WasmRequest) ([]byte, error) {
	// The asker gets one of two refusals, as before. Why it was refused
	// stays here, in this clone's own record of the exchange.
	why := "refused"
	if id, ok := p2p.Exchange(ctx); ok {
		var span *observe.Span
		ctx, span = observe.Root(ctx, "clone.answer", hex.EncodeToString(id[:16]), observe.TraceID(id[:16]), observe.SpanID(id[16:24]))
		defer func() { span.End(why) }()
	}
	w.calls.RLock()
	defer w.calls.RUnlock()
	r := w.granted
	if q.Release != w.pin.Digest || q.Activation != w.activation || !w.invites(requester) || !slices.Contains(r.Routes, q.Route) ||
		!w.valid(ctx) || r.VerifyActivation(q.Approval, w.activation, time.Now()) != nil {
		return nil, p2p.ErrDenied
	}
	if !w.invoke.TryLock() {
		why = "running"
		return nil, p2p.ErrDenied
	}
	defer w.invoke.Unlock()
	if w.hold.ConsumeTraffic(ctx, p2p.WasmExchangeBytes) != nil {
		why = "traffic"
		return nil, p2p.ErrBusy
	}
	end := r.Expires
	if w.paidDir != "" {
		term, err := readPaidTerm(w.paidDir, w.pin.Digest, w.activation, r.Expires)
		if err != nil || term.Until <= time.Now().Unix() {
			return nil, p2p.ErrDenied
		}
		end = term.Until
	}
	call, cancel := context.WithDeadline(ctx, time.Unix(end, 0))
	defer cancel()
	memory, limit := r.Limits()
	reply, err := w.runner.RunWithin(call, w.capacity, memory, limit, w.data, r.Component, q.Route, q.Input)
	if err != nil || reply == nil || !w.valid(call) {
		if why = "expired"; err != nil {
			why = runtime.Outcome(nil, err)
		}
		return nil, p2p.ErrDenied
	}
	// The exchange paid for a small reply. Pay for the rest of a larger
	// one in steps, at the pace of the traffic limit.
	for extra := len(reply) - p2p.WasmIncludedOutput; extra > 0; extra -= artifacts.ChunkSize {
		if !w.chargeChunk(call) {
			why = "traffic"
			return nil, p2p.ErrBusy
		}
	}
	if w.paidDir != "" {
		term, err := readPaidTerm(w.paidDir, w.pin.Digest, w.activation, r.Expires)
		if err != nil || term.Until <= time.Now().Unix() || !w.valid(call) {
			why = "expired"
			return nil, p2p.ErrDenied
		}
	}
	why = "ok"
	return reply, nil
}
