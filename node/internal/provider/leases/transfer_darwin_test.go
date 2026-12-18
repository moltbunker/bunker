//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage"
)

// Inject one interrupted stream and one corrupted reply after real source
// authorization. The recipients cannot see this control or skip validation.
type interruptedSource struct {
	*Source
	b, c                   [32]byte
	first, second, corrupt atomic.Uint32
}

func (s *interruptedSource) Chunk(ctx context.Context, key []byte, digest [32]byte, i uint32) ([]byte, error) {
	part, err := s.Source.Chunk(ctx, key, digest, i)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(key, s.b[:]) {
		if i == 0 {
			s.first.Add(1)
		} else if s.second.Add(1) == 1 {
			return nil, context.Canceled
		}
	}
	if bytes.Equal(key, s.c[:]) && i == 0 && s.corrupt.Add(1) == 1 {
		part[0] ^= 1
	}
	return part, nil
}

type transferNode struct {
	*node
	cfg        Config
	slot       Slot
	store      *artifacts.Store
	validator  *runtime.PaperValidator
	replica    *runtime.PaperReplica
	transfer   *Transfer
	manager    *Manager
	host       *p2p.Host
	receipt    []byte
	ready      *Readiness
	probe      peer.Probe
	readyReply []byte
	retention  p2p.RetentionService
	serving    p2p.PaperService
	directory  p2p.DirectoryService
	listeners  []string
}

func (n *transferNode) openCache(t *testing.T, v release.Verified) {
	t.Helper()
	dir := filepath.Join(n.profile.Dir(), "components")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	store, err := artifacts.Open(t.Context(), dir, n.slot.StorageBytes)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	n.store = store
	n.transfer, err = n.manager.Transfer(n.slot, v, store, n.validator)
	if err != nil {
		t.Fatal(err)
	}
}

func (n *transferNode) setupWithWorker(t *testing.T, mode provider.Mode, v release.Verified, path string, pin [32]byte, worker string, workerPin [32]byte) *runtime.PaperReplica {
	t.Helper()
	// Even this oversized host has just one installed supervisor pair.
	s, err := scheduler.New(settings.Limits{MaxJobs: 6, MemoryBytes: 3 << 30, StorageBytes: 512 << 20, TrafficBytesPerSecond: 2 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Update(scheduler.Sample{ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true, PressureKnown: true,
		FreeDiskBytes: 4 << 30, FreeMemoryBytes: 4 << 30}); err != nil {
		t.Fatal(err)
	}
	// Only telemetry is controlled. Both isolated processes must run before
	// the provider may advertise or restore reservations.
	cfg := provider.Config{Network: n.slot.Network, Mode: mode, Terms: provider.Terms{
		Limits: n.slot.Limits, WorkerMemoryBytes: n.slot.WorkerMemoryBytes, RetentionSeconds: 28800}}
	n.validator = runtime.NewPaperValidator(path, pin, privateDir(t), s)
	n.replica = runtime.NewPaperReplica(worker, workerPin, privateDir(t), s)
	ad, err := provider.NewPaperAdvertiser(cfg, n.id, s, n.replica, n.validator)
	if err != nil {
		t.Fatal(err)
	}
	if mode == provider.Hybrid {
		if _, err := ad.Local(t.Context()); !errors.Is(err, provider.ErrUnavailable) {
			t.Fatal("unqualified offer", err)
		}
	}
	if err := ad.CheckInstallation(t.Context(), loadLocal(t, "target/paper-index.component.wasm")); err != nil {
		t.Fatal("installed validator and worker", err)
	}
	if s.Stats().ActiveJobs != 0 {
		t.Fatal("qualification leaked capacity")
	}
	n.cfg = Config{Network: n.slot.Network, Identity: n.id, Advertiser: ad, Capacity: s, Store: n.db, Approved: []Slot{n.slot}, Now: time.Now}
	n.manager = openManager(t, n.cfg)
	n.openCache(t, v)
	return n.replica
}

func (n *transferNode) listen(t *testing.T, source p2p.ArtifactSource, invited ...ed25519.PublicKey) {
	t.Helper()
	listen := []string{"/ip4/127.0.0.1/tcp/0", "/ip4/127.0.0.1/udp/0/quic-v1"}
	switch n.slot.Slot {
	case 2:
		listen = listen[1:]
	case 3:
		listen = listen[:1]
	}
	if len(n.listeners) > 0 {
		listen = n.listeners
	}
	h, err := p2p.Start(t.Context(), n.id, p2p.Config{Enabled: true, Network: n.slot.Network, Invited: invited,
		Listen: listen, Advertiser: n.cfg.Advertiser, Leases: n.manager, Artifacts: source, Readiness: n.ready, Retention: n.retention, Paper: n.serving, Directory: n.directory})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	n.host = h
}

func (n *transferNode) reserve(t *testing.T, a *transferNode, intent storage.Intent) {
	t.Helper()
	n.reserveFor(t, a, intent, "author")
}

func (n *transferNode) reserveFor(t *testing.T, a *transferNode, intent storage.Intent, caller string) {
	t.Helper()
	ctx := t.Context()
	var offer provider.SignedOffer
	var err error
	if n == a {
		offer, err = a.cfg.Advertiser.Local(ctx)
	} else {
		offer, err = a.host.QueryOffer(ctx, n.host.Contact())
	}
	if err != nil {
		t.Fatal("offer", err)
	}
	proposal, err := a.host.ProposeLease(n.slot, offer)
	if err != nil {
		t.Fatal(err)
	}
	key := storage.LeaseIntent{Caller: caller, Deployment: intent.ID, LeaseID: n.slot.ID, PlanDigest: intent.Digest}
	n.receipt, err = Submit(ctx, a.host, a.db, key, n.host.Contact(), n.slot, proposal)
	if err != nil {
		t.Fatal("reservation", err)
	}
	free, _ := n.cfg.Capacity.Remaining()
	if _, err := provider.PaperCapacity(free); err != nil {
		t.Fatal("test needs enough resources to distinguish occupancy from host limits", err)
	}
	n.requireNoOffer(t)
}

func (n *transferNode) requireNoOffer(t *testing.T) {
	t.Helper()
	if _, err := n.cfg.Advertiser.Issue(t.Context(), n.slot.Requester[:], [32]byte{1}); !errors.Is(err, provider.ErrUnavailable) {
		t.Fatal("installation offered without fresh unoccupied qualification", err)
	}
}

// localImage creates and signs a fresh copy. Keep the fault tied to that
// inode, never a caller-supplied path or the original build artifact.
func faultImage(t *testing.T, name string) (string, [32]byte, func()) {
	t.Helper()
	path, pin := localImage(t, name)
	tmp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	rel, err := filepath.Rel(tmp, dir)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		t.Fatal("expected a disposable test directory")
	}
	parent, err := os.Lstat(dir)
	if err != nil || parent.Mode() != os.ModeDir|0o700 || parent.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		t.Fatal("expected a private fixture directory", err)
	}
	build, err := os.Stat(local(t, "target/debug/"+name))
	if err != nil {
		t.Fatal(err)
	}
	copyInfo, err := os.Lstat(path)
	if err != nil || !copyInfo.Mode().IsRegular() || os.SameFile(copyInfo, build) {
		t.Fatal("expected an independent fixture executable", err)
	}
	return path, pin, func() {
		t.Helper()
		file, err := os.OpenFile(path, os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || !os.SameFile(info, copyInfo) {
			t.Fatal("fixture executable replaced", err)
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o077 != 0 {
			t.Fatal("fixture executable is not private")
		}
		var first [1]byte
		if _, err := file.ReadAt(first[:], 0); err != nil {
			t.Fatal(err)
		}
		first[0] ^= 1
		if _, err := file.WriteAt(first[:], 0); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSignedRetention(t *testing.T) {
	ctx := t.Context()
	f := signedFixture(t)
	v := f.verify(t)
	if len(v.Chunks()) != 2 {
		t.Fatal("fixture no longer crosses exactly one chunk boundary")
	}
	path, pin := localImage(t, "bunker-validator")
	worker, workerPin := localImage(t, "bunker-worker")
	faultWorker, faultPin, breakWorker := faultImage(t, "bunker-worker")
	a, b, c := &transferNode{node: freshNode(t)}, &transferNode{node: freshNode(t)}, &transferNode{node: freshNode(t)}
	intent, err := a.db.BeginIntent(ctx, "author", "deploy", v.PlanDigest(), f.approvalID)
	if err != nil {
		t.Fatal(err)
	}
	nodes := []*transferNode{a, b, c}
	now := time.Now()
	for i, n := range nodes {
		mode := provider.ProviderOnly
		if n == a {
			mode = provider.Hybrid
		}
		n.slot = slotFor(a.node, n.node, uint32(i+1), now)
		n.slot.Deployment, n.slot.Agent, n.slot.Release = intent.ID, f.pin.Agent, f.pin.Digest
		n.slot.WorkerMemoryBytes = 512 << 20
		image, imagePin := worker, workerPin
		if n == b {
			image, imagePin = faultWorker, faultPin
		}
		n.setupWithWorker(t, mode, f.verify(t), path, pin, image, imagePin)
		n.ready, err = n.manager.ApproveProbe(n.slot, n.replica.Probe())
		if err != nil {
			t.Fatal(err)
		}
		if n.ready.Attach(ctx, n.transfer) == nil {
			t.Fatal("attached unchecked component")
		}
	}
	bad := b.slot
	bad.Generation++
	if _, err := b.manager.Transfer(bad, v, b.store, b.validator); err == nil {
		t.Fatal("stale generation")
	}
	if _, err := a.transfer.Source("author", []Slot{bad}); err == nil {
		t.Fatal("changed recipient generation")
	}
	source, err := a.transfer.Source("author", []Slot{b.slot, c.slot})
	if err != nil {
		t.Fatal(err)
	}
	fault := &interruptedSource{Source: source, b: b.slot.Provider, c: c.slot.Provider}
	a.listen(t, fault, b.id.Public(), c.id.Public())
	b.listen(t, nil, a.id.Public())
	c.listen(t, nil, a.id.Public())
	if err := source.Stage(ctx, f.component); err == nil {
		t.Fatal("staged before reservation")
	}
	a.reserve(t, a, intent)
	if err := source.Stage(ctx, f.component); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("staging must require a separate release decision", err)
	}
	for _, n := range nodes {
		if err := n.db.AuthorizeRelease(ctx, f.verify(t)); err != nil {
			t.Fatal("operator release decision", err)
		}
	}
	if err := source.Stage(ctx, f.component); err != nil {
		t.Fatal("stage", err)
	}
	if _, err := source.Chunk(ctx, b.id.Public(), f.pin.Digest, 0); err == nil {
		t.Fatal("served before remote reservation")
	}
	b.reserve(t, a, intent)
	c.reserve(t, a, intent)

	if _, err := source.Chunk(ctx, a.id.Public(), f.pin.Digest, 0); err == nil {
		t.Fatal("served wrong peer")
	}
	if _, err := source.Chunk(ctx, b.id.Public(), v.Component(), 0); err == nil {
		t.Fatal("served component as release")
	}
	if _, err := source.Chunk(ctx, b.id.Public(), f.pin.Digest, 2); err == nil {
		t.Fatal("served missing chunk")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := b.transfer.Retain(canceled, b.host); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel", err)
	}
	if err := b.transfer.Retain(ctx, b.host); err == nil || fault.first.Load() != 1 || fault.second.Load() != 1 {
		t.Fatal("expected interruption after verified first chunk", err, fault.first.Load(), fault.second.Load())
	}
	if err := c.transfer.Retain(ctx, c.host); !errors.Is(err, release.ErrInvalid) || fault.corrupt.Load() != 1 {
		t.Fatal("corrupt response", err)
	}
	for _, n := range nodes[1:] {
		if _, err := n.store.Read(ctx, v.Component(), v.Size()); !errors.Is(err, artifacts.ErrNotFound) {
			t.Fatal("partial publication", err)
		}
		if err := n.store.Close(); err != nil {
			t.Fatal(err)
		}
		n.openCache(t, f.verify(t))
		if err := n.transfer.Retain(ctx, n.host); err != nil {
			t.Fatal("resume", n.slot.Slot, err)
		}
		if n.cfg.Capacity.Stats().ActiveJobs != 2 {
			t.Fatal("validator slot leaked")
		}
	}
	if fault.first.Load() != 1 || fault.second.Load() != 2 || fault.corrupt.Load() != 2 {
		t.Fatal("unverified resumption", fault.first.Load(), fault.second.Load(), fault.corrupt.Load())
	}
	for _, n := range nodes {
		n.checkProbe(t, a)
	}
	a.checkReplayAfterCooldown(t)
	if _, err := a.db.CancelIntent(ctx, "author", intent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Chunk(ctx, b.id.Public(), f.pin.Digest, 0); err == nil {
		t.Fatal("served after cancellation")
	}
	if err := source.Stage(ctx, f.component); err == nil {
		t.Fatal("staged after cancellation")
	}
	if _, err := a.ready.Candidate(ctx, a.probe); !errors.Is(err, storage.ErrIntentConflict) {
		t.Fatal("cancelled hybrid candidate", err)
	}
	if err := a.ready.Attach(ctx, a.transfer); !errors.Is(err, storage.ErrIntentConflict) {
		t.Fatal("attached cancelled hybrid intent", err)
	}
	if _, _, err := a.host.ProbeReadiness(ctx, a.host.Contact(), a.slot, a.receipt); err == nil {
		t.Fatal("probed cancelled hybrid intent")
	}
	if err := a.host.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.store.Close(); err != nil {
		t.Fatal(err)
	}

	for _, n := range nodes[1:] {
		n.refreshSample(t)
		if err := n.store.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := n.ready.Candidate(ctx, n.probe); !errors.Is(err, artifacts.ErrClosed) {
			t.Fatal("stale candidate after store close", err)
		}
		n.openCache(t, f.verify(t))
		data, err := n.store.Read(ctx, v.Component(), v.Size())
		if err != nil || v.CheckContent(data) != nil || !bytes.Equal(data, f.component) {
			t.Fatal("independent retention", err)
		}
		if err := n.transfer.Retain(ctx, n.host); err != nil {
			t.Fatal("revalidate cache without sender", err)
		}
		if n == b {
			breakWorker()
			n.failedLaunch(t)
			continue
		}
		if err := n.db.RevokeRelease(ctx, f.pin); err != nil {
			t.Fatal(err)
		}
		if err := n.ready.Attach(ctx, n.transfer); !errors.Is(err, release.ErrInvalid) {
			t.Fatal("re-attached revoked release", err)
		}
		if err := n.transfer.Retain(ctx, n.host); !errors.Is(err, release.ErrInvalid) {
			t.Fatal("cache hit bypassed revocation", err)
		}
		if err := n.manager.Release(ctx, n.slot.ID, n.receipt); err != nil {
			t.Fatal(err)
		}
		if err := n.transfer.Retain(ctx, n.host); !errors.Is(err, ErrDenied) {
			t.Fatal("lease no longer held", err)
		}
	}
}

func TestValidatorFailureReleasesHold(t *testing.T) {
	ctx := t.Context()
	f := signedFixture(t)
	v := f.verify(t)
	a := &transferNode{node: freshNode(t)}
	b := freshNode(t)
	intent, err := a.db.BeginIntent(ctx, "author", "deploy", v.PlanDigest(), f.approvalID)
	if err != nil {
		t.Fatal(err)
	}
	path, pin, breakValidator := faultImage(t, "bunker-validator")
	worker, workerPin := localImage(t, "bunker-worker")
	now := time.Now()
	a.slot = slotFor(a.node, a.node, 1, now)
	a.slot.WorkerMemoryBytes = 512 << 20
	a.slot.Deployment, a.slot.Agent, a.slot.Release = intent.ID, f.pin.Agent, f.pin.Digest
	target := slotFor(a.node, b, 2, now)
	target.WorkerMemoryBytes = 512 << 20
	target.Deployment, target.Agent, target.Release = intent.ID, f.pin.Agent, f.pin.Digest
	a.setupWithWorker(t, provider.Hybrid, v, path, pin, worker, workerPin)
	a.ready, err = a.manager.ApproveProbe(a.slot, a.replica.Probe())
	if err != nil {
		t.Fatal(err)
	}
	source, err := a.transfer.Source("author", []Slot{target})
	if err != nil {
		t.Fatal(err)
	}
	a.listen(t, source, b.id.Public())
	a.reserve(t, a, intent)
	if err := a.db.AuthorizeRelease(ctx, v); err != nil {
		t.Fatal(err)
	}
	breakValidator()
	if err := source.Stage(ctx, f.component); !errors.Is(err, runtime.ErrExecutable) {
		t.Fatal("validator pin", err)
	}
	if a.ready.Attach(ctx, a.transfer) == nil {
		t.Fatal("attached rejected bytes")
	}
	if _, err := a.store.Read(ctx, v.Component(), v.Size()); !errors.Is(err, artifacts.ErrNotFound) {
		t.Fatal("rejected bytes published", err)
	}
	held, err := a.db.HeldLeases(ctx, time.Now().UnixMilli())
	if err != nil || len(held) != 0 || a.cfg.Capacity.Stats().ActiveJobs != 0 {
		t.Fatal("failed validator leaked capacity", err)
	}
	a.requireNoOffer(t)
}
