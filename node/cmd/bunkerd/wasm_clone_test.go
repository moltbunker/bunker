//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/wasmapp"
)

// memberSource serves the transfer chunks of one program to one clone and
// records each request. A damage function may change one answer.
type memberSource struct {
	id     *peer.Identity
	data   []byte
	clone  ed25519.PublicKey
	damage map[uint32]func([]byte) []byte
	mu     sync.Mutex
	asked  []uint32
}

func (m *memberSource) MatchesSource(network string, id *peer.Identity) bool {
	return network == "wasm" && id == m.id
}
func (m *memberSource) AllowsRecipient(key []byte, _ string) bool { return bytes.Equal(key, m.clone) }
func (m *memberSource) Chunk(_ context.Context, _ []byte, _ [32]byte, index uint32) ([]byte, error) {
	m.mu.Lock()
	m.asked = append(m.asked, index)
	m.mu.Unlock()
	start := int(index) * artifacts.ChunkSize
	if start >= len(m.data) {
		return nil, p2p.ErrDenied
	}
	b := bytes.Clone(m.data[start:min(start+artifacts.ChunkSize, len(m.data))])
	if change := m.damage[index]; change != nil {
		b = change(b)
	}
	return b, nil
}
func (m *memberSource) requests() []uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.asked)
}

// A clone of a program over 2 MiB fetches each 32 KiB piece as two
// transfers from one member. A member whose transfer is wrong or short is
// passed over for that piece only. The clone then serves its stored bytes
// by transfer index, up to the last short transfer and no further.
func TestCloneFetchesPiecesAsTransfers(t *testing.T) {
	ctx := t.Context()
	dir := testDirectory(t)
	p, err := profile.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	db, err := storage.Open(ctx, p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	identity := func(dir string) *peer.Identity {
		id, err := peer.LoadOrCreate(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = id.Close() })
		return id
	}
	self, two, three := identity(p.Dir()), identity(testDirectory(t)), identity(testDirectory(t))

	// 65 pieces of 32 KiB. The last piece is one full transfer and 5 bytes.
	data := make([]byte, 2<<20+16<<10+5)
	for i := range data {
		data[i] = byte(i*31 + i>>14)
	}
	copy(data, "\x00asm\x0d\x00\x01\x00")
	last := uint32((len(data) - 1) / artifacts.ChunkSize)
	flip := func(b []byte) []byte { b[100] ^= 1; return b }
	short := func(b []byte) []byte { return b[:100] }
	members := []*memberSource{
		{id: two, data: data, clone: self.Public(), damage: map[uint32]func([]byte) []byte{7: flip, 20: short}},
		{id: three, data: data, clone: self.Public()},
	}
	start := func(id *peer.Identity, invited []ed25519.PublicKey, source *memberSource) *p2p.Host {
		cfg := p2p.Config{Enabled: true, Network: "wasm", Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Invited: invited}
		if source != nil {
			cfg.Artifacts = source
		}
		h, err := p2p.Start(ctx, id, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close() })
		return h
	}
	host := start(self, []ed25519.PublicKey{two.Public(), three.Public()}, nil)
	h2 := start(two, []ed25519.PublicKey{self.Public()}, members[0])
	h3 := start(three, []ed25519.PublicKey{self.Public()}, members[1])

	owner, ownerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	spare, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r := wasmapp.Release{Domain: "bunker/wasm-release", Version: 3, Network: "wasm", Owner: [32]byte(owner), Agent: [32]byte{1},
		Generation: 1, Component: sha256.Sum256(data), Size: uint32(len(data)), Receipt: [32]byte{2}, Routes: []string{"shift"},
		Probe: []byte{}, Expected: [32]byte{3}, Memory: 512 << 20, Issued: now.Unix() - 10, Expires: now.Unix() + 600,
		Providers: [3][32]byte{[32]byte(self.Public()), [32]byte(two.Public()), [32]byte(three.Public())},
		Endpoints: [3]string{host.Contact().Addrs[0], h2.Contact().Addrs[0], h3.Contact().Addrs[0]},
		Spares:    []wasmapp.Spare{{Slot: 1, Key: [32]byte(spare), Endpoint: "/ip4/127.0.0.1/tcp/4999"}}}
	piece := artifacts.PieceSize(r.Size)
	for i := 0; i < len(data); i += piece {
		r.Chunks = append(r.Chunks, sha256.Sum256(data[i:min(i+piece, len(data))]))
	}
	if piece != 32<<10 || len(r.Chunks) != 65 || last != 129 {
		t.Fatal("unexpected layout")
	}
	payload, err := r.Payload(now)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := records.Seal(ownerKey, payload)
	if err != nil {
		t.Fatal(err)
	}
	pin := release.Pin{Network: "wasm", Owner: r.Owner, Agent: r.Agent, Generation: 1, Digest: sha256.Sum256(payload)}

	capacity, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 256 << 20, TrafficBytesPerSecond: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	// This fixture has no worker. Exercise actual reservations and transfers
	// with enough capacity regardless of unrelated work on the test host.
	refresh := func() {
		t.Helper()
		if err := capacity.Update(scheduler.Sample{
			ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true, PressureKnown: true,
			FreeMemoryBytes: 8 << 30, FreeDiskBytes: 8 << 30,
		}); err != nil {
			t.Fatal(err)
		}
	}
	refresh()
	quota := wasmCacheQuota(r.Size)
	hold, err := capacity.Reserve(ctx, scheduler.Job{ID: "wasm-replica", MemoryBytes: wasmHoldMemory, StorageBytes: quota, TrafficBytesPerSecond: 1 << 20})
	if err != nil {
		t.Fatal("reserve a clone on this host", err)
	}
	t.Cleanup(hold.Release)
	cacheDir := filepath.Join(dir, "wasm-components")
	if err := os.Mkdir(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	cache, err := artifacts.Open(ctx, cacheDir, quota)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cache.Close() })
	origin, ok := monitor.ContinuousTime()
	if !ok {
		t.Fatal("no continuous clock")
	}
	life, stop := context.WithCancel(ctx)
	t.Cleanup(stop)
	// No worker exists, so the canary refuses after every piece is stored.
	w := &wasmReplica{id: self, db: db, capacity: capacity, hold: hold, cache: cache, dir: dir, granted: r, pin: pin,
		runner:   runtime.NewLocalRunner(filepath.Join(dir, "absent", "bunker-worker"), [32]byte{1}, dir),
		approval: signed, invited: []ed25519.PublicKey{two.Public(), three.Public()}, endpoint: host.Contact().Addrs[0],
		life: life, stop: stop, origin: origin, budget: 10 * time.Minute}
	// Keep the same capacity source during the transfers. A live monitor
	// would replace the fixture sample as soon as the first piece arrived.
	watch := func(active context.Context) <-chan struct{} {
		refresh()
		return active.Done()
	}
	if err := w.stageWithMonitor(ctx, host, watch); !errors.Is(err, errWasmReplica) {
		t.Fatal("staged without a canary", err)
	}

	var everyButOne []uint32
	for i := range last + 1 {
		if i != 21 {
			everyButOne = append(everyButOne, i)
		}
	}
	if got := members[0].requests(); !slices.Equal(got, everyButOne) {
		t.Fatalf("slot 2 was asked for %d transfers", len(got))
	}
	if got := members[1].requests(); !slices.Equal(got, []uint32{6, 7, 20, 21}) {
		t.Fatalf("slot 3 was asked for %v", got)
	}
	// Every piece was stored: a retry needs no member at all.
	stored, err := cache.Fetch(ctx, r.Component, r.Size, r.Chunks, func(context.Context, uint32) ([]byte, error) {
		t.Fatal("a stored piece was fetched again")
		return nil, nil
	}, func(context.Context, []byte) error { return nil })
	if err != nil || !bytes.Equal(stored, data) {
		t.Fatal("stored program", err)
	}

	// Serve the stored bytes as Stage does after a passing canary.
	if err := db.StageWasm(ctx, signed, pin); err != nil {
		t.Fatal(err)
	}
	w.data = stored
	w.ready.Store(true)
	refresh()
	for _, index := range []uint32{0, 7, last} {
		at := int(index) * artifacts.ChunkSize
		b, err := w.Chunk(ctx, two.Public(), pin.Digest, index)
		if err != nil || !bytes.Equal(b, data[at:min(at+artifacts.ChunkSize, len(data))]) {
			t.Fatalf("transfer %d: %d bytes, %v", index, len(b), err)
		}
	}
	if b, _ := w.Chunk(ctx, two.Public(), pin.Digest, last); len(b) != 5 {
		t.Fatal("last transfer is not short")
	}
	for _, index := range []uint32{last + 1, 4095} {
		if b, err := w.Chunk(ctx, two.Public(), pin.Digest, index); !errors.Is(err, p2p.ErrDenied) || b != nil {
			t.Fatalf("served transfer %d", index)
		}
	}
}
