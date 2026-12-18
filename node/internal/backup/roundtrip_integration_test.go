//go:build integration && darwin

package backup_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/backup"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

// Each boot takes its own profile lock, reopens the identity and creates a
// new transport. The reader can start while the owner journal stays closed.
type backupPeer struct {
	profile *profile.Profile
	id      *peer.Identity
	db      *storage.Store
	host    *p2p.Host
}

func openBackupPeer(t *testing.T, ctx context.Context, dir string, first, withDB bool) *backupPeer {
	t.Helper()
	open, load, store := profile.OpenExisting, peer.LoadExisting, storage.OpenExisting
	if first {
		open, load, store = profile.Open, peer.LoadOrCreate, storage.Open
	}
	p, err := open(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := &backupPeer{profile: p}
	t.Cleanup(func() {
		if n.host != nil {
			if err := n.host.Close(); err != nil {
				t.Error(err)
			}
		}
		if n.db != nil {
			if err := n.db.Close(); err != nil {
				t.Error(err)
			}
		}
		if err := n.id.Close(); err != nil {
			t.Error(err)
		}
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})
	n.id, err = load(p.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if withDB {
		n.db, err = store(ctx, p.Dir())
		if err != nil {
			t.Fatal(err)
		}
	}
	return n
}

func (n *backupPeer) stop(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := n.host.Close(); err != nil {
		t.Fatal(err)
	}
	if n.db != nil {
		if err := n.db.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(n.id.Close(), n.profile.Close()); err != nil {
		t.Fatal(err)
	}
}

func (n *backupPeer) start(t *testing.T, ctx context.Context, cfg p2p.Config) {
	t.Helper()
	h, err := p2p.Start(ctx, n.id, cfg)
	if err != nil {
		t.Fatal(err)
	}
	n.host = h
}

func (n *backupPeer) serve(t *testing.T, ctx context.Context, hold recovery.Hold, listener string, clock *testkit.Clock) {
	t.Helper()
	p := hold.Agreement().Placement()
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 1 << 30, TrafficBytesPerSecond: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	// The storage-only node doesn't advertise any compute readiness.
	ad, err := provider.New(provider.Config{Network: p.Network, Mode: provider.ProviderOnly,
		Terms: provider.Terms{Limits: manifest.Limits{InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20, FuelPerEvent: 10000000, WallMS: 1000, ParallelEvents: 2},
			WorkerMemoryBytes: 128 << 20, RetentionSeconds: 28800}}, n.id, capacity, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	// The authorized object fills the entire local quota. An exact retry must
	// reuse the committed copy.
	server, err := backup.NewProvider(n.db, n.id, p.Network, int64(p.Size), clock.Now, hold)
	if err != nil {
		t.Fatal(err)
	}
	n.start(t, ctx, p2p.Config{Enabled: true, Network: p.Network, Listen: []string{listener}, Invited: []ed25519.PublicKey{p.Requester[:]}, Advertiser: ad, Backup: server})
}

func TestBackupRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	const tcp = "/ip4/127.0.0.1/tcp/0"
	const quic = "/ip4/127.0.0.1/udp/0/quic-v1"
	root := t.TempDir()
	dirA, dirB, dirC := filepath.Join(root, "a"), filepath.Join(root, "b"), filepath.Join(root, "c")
	a, b, c := openBackupPeer(t, ctx, dirA, true, true), openBackupPeer(t, ctx, dirB, true, true), openBackupPeer(t, ctx, dirC, true, true)
	var seed, key [32]byte
	rand.Read(seed[:])
	rand.Read(key[:])
	defer clear(seed[:])
	defer clear(key[:])
	program := storage.OwnerProgram{Agent: policy.Digest{1}, Release: policy.Digest{2}, Schema: policy.Digest{3}, StateBytes: 32}
	auth := testkit.NewTransition(t, seed, program.Scope)
	anchor := auth.Evaluator.Anchor()
	clock := auth.Clock
	scope := program.Scope(anchor.Network, anchor.Owner, anchor.Audience)
	f := testkit.NewRecovery(t, seed, anchor, scope, program.Agent, program.Release, program.Schema)
	calls := 0
	newWriter := func() *storage.Writer {
		t.Helper()
		w, err := a.db.NewWriter(auth.Evaluator, program, auth.Limits, key, func(_ context.Context, in storage.OwnerInvocation) (storage.OwnerChange, error) {
			calls++
			digest := sha256.Sum256(in.Payload)
			return storage.OwnerChange{NextState: digest[:], Reply: []byte("committed")}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	writer := newWriter()
	input := make([]byte, 2*p2p.BackupChunkSize+123)
	rand.Read(input)
	msg := storage.OwnerMessage{Sender: auth.Sender, ID: "large-event", Grants: auth.Grants, Payload: input}
	local, err := writer.Apply(ctx, msg)
	if err != nil || local.Replayed || local.Revision != 1 || string(local.Reply) != "committed" {
		t.Fatal("local commit", err)
	}
	pin := recovery.Pin{Event: local.Event, Revision: local.Revision, Authority: f.Digest, Previous: recovery.Genesis(scope.Destination)}
	draft, err := writer.FreezeCheckpoint(ctx, pin, f.Approval)
	if err != nil {
		t.Fatal(err)
	}
	object, err := writer.SignCheckpoint(ctx, pin, f.Approval, draft, f.Signer)
	if err != nil {
		t.Fatal(err)
	}
	head := sha256.Sum256(object.Signature)
	raw, err := object.MarshalBinary()
	if err != nil || len(raw) <= 2*p2p.BackupChunkSize || bytes.Contains(raw, input) {
		t.Fatal("checkpoint framing", err)
	}
	now := clock.Now().Unix()
	placement := recovery.Placement{Domain: recovery.PlacementDomain, Version: 1, Network: anchor.Network, Owner: anchor.Owner, Requester: policy.Key(a.id.Public()),
		ProviderB: policy.Key(b.id.Public()), ProviderC: policy.Key(c.id.Public()), LeaseB: policy.Digest{4}, LeaseC: policy.Digest{5},
		Stream: scope.Destination, Revision: local.Revision, Checkpoint: head, Digest: sha256.Sum256(raw), Size: uint64(len(raw)), Starts: now, Ends: now + 30}
	packet, err := placement.Payload()
	if err != nil {
		t.Fatal(err)
	}
	ownerSeed := sha256.Sum256(append(seed[:], "owner"...))
	owner := ed25519.NewKeyFromSeed(ownerSeed[:])
	signed, err := records.Seal(owner, packet)
	clear(owner)
	clear(ownerSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	agreement, err := placement.Accept(signed, now)
	if err != nil {
		t.Fatal(err)
	}
	holdB, err := agreement.Hold(2)
	if err != nil {
		t.Fatal(err)
	}
	holdC, err := agreement.Hold(3)
	if err != nil {
		t.Fatal(err)
	}

	client := p2p.Config{Enabled: true, Network: placement.Network, OutboundOnly: true, Invited: []ed25519.PublicKey{placement.ProviderB[:], placement.ProviderC[:]}}
	a.start(t, ctx, client)
	b.serve(t, ctx, holdB, tcp, clock)
	c.serve(t, ctx, holdC, quic, clock)
	contactB, contactC := b.host.Contact(), c.host.Contact()
	c.stop(t, ctx)
	begin := func(w *storage.Writer) *storage.Backup {
		t.Helper()
		session, err := w.BeginBackup(ctx, pin, f.Approval, agreement)
		if err != nil {
			t.Fatal("begin backup", err)
		}
		return session
	}
	session := begin(writer)
	expect := func(copies int) {
		t.Helper()
		status, err := session.Status(ctx)
		if err != nil || status.Copies != copies || status.Confirmed != (copies == 2) || (status.Confirmed && status.Until != placement.Ends) {
			t.Fatalf("want %d confirmed copies, got %+v (error %v)", copies, status, err)
		}
	}
	expect(0)
	// Interrupt after accepting a single chunk. No complete copy can be
	// downloaded or attested. Retrying the prefix must be harmless.
	var nonce policy.Digest
	rand.Read(nonce[:])
	chunk := raw[:p2p.BackupChunkSize]
	response, err := a.host.ExchangeBackup(ctx, contactB, p2p.BackupRequest{Action: p2p.BackupPut, Hold: holdB.ID(), Challenge: nonce, Data: chunk}, func(ctx context.Context) error {
		if !agreement.Active(clock.Now().Unix()) {
			return recovery.ErrPlacement
		}
		return ctx.Err()
	})
	digest := sha256.Sum256(chunk)
	if err != nil || !bytes.Equal(response, digest[:]) {
		t.Fatal("first chunk", err)
	}
	if _, err := backup.Fetch(ctx, a.host, contactB, holdB, clock.Now); err == nil {
		t.Fatal("read an incomplete checkpoint")
	}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if err := backup.Replicate(stopped, session, a.host, contactB, 2); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancelled replication", err)
	}
	expect(0)
	for range 2 {
		if err := backup.Replicate(ctx, session, a.host, contactB, 2); err != nil {
			t.Fatal("replicate B", err)
		}
		expect(1)
	}
	if err := backup.Replicate(ctx, session, a.host, contactB, 3); err == nil {
		t.Fatal("B counted for C")
	}
	if err := backup.Replicate(ctx, session, a.host, contactC, 3); err == nil {
		t.Fatal("absent provider acknowledged backup")
	}
	expect(1)
	// Reopen the requester with its original encrypted journal. C must
	// independently seal a receipt before both commitments can be counted.
	a.stop(t, ctx)
	a = openBackupPeer(t, ctx, dirA, false, true)
	a.start(t, ctx, client)
	writer = newWriter()
	session = begin(writer)
	expect(1)
	c = openBackupPeer(t, ctx, dirC, false, true)
	c.serve(t, ctx, holdC, quic, clock)
	if err := backup.Replicate(ctx, session, a.host, c.host.Contact(), 3); err != nil {
		t.Fatal("replicate C", err)
	}
	expect(2)
	a.stop(t, ctx)
	b.stop(t, ctx)
	c.stop(t, ctx)
	// Discard the original encrypted object and restart both services.
	// A fresh transport uses the approved requester identity, external
	// pins and recovery keys. The owner database stays closed for readback.
	session = nil
	writer = nil
	clear(raw)
	clear(object.Signature)
	clear(object.Ciphertext)
	a = openBackupPeer(t, ctx, dirA, false, false)
	a.start(t, ctx, client)
	b = openBackupPeer(t, ctx, dirB, false, true)
	c = openBackupPeer(t, ctx, dirC, false, true)
	b.serve(t, ctx, holdB, tcp, clock)
	c.serve(t, ctx, holdC, quic, clock)
	contactB, contactC = b.host.Contact(), c.host.Contact()
	for i, source := range []*backupPeer{b, c} {
		hold := []recovery.Hold{holdB, holdC}[i]
		received, err := backup.Fetch(ctx, a.host, source.host.Contact(), hold, clock.Now)
		if err != nil {
			t.Fatal("read after provider restart", hold.Slot(), err)
		}
		encrypted, err := received.MarshalBinary()
		if err != nil || sha256.Sum256(encrypted) != placement.Digest || sha256.Sum256(received.Signature) != head {
			t.Fatal("changed remote object", err)
		}
		logical, err := recovery.Open(anchor, f.Approval, pin, head, received, f.Readers[i])
		state := sha256.Sum256(input)
		if err != nil || !bytes.Contains(logical, input) || !bytes.Contains(logical, state[:]) || !bytes.Contains(logical, local.Reply) {
			t.Fatal("recovered logical record", err)
		}
		clear(logical)
		// Each independent readback must populate a usable fresh journal
		// without the original key, database or invocation callback.
		target := openBackupPeer(t, ctx, filepath.Join(root, []string{"restore-b", "restore-c"}[i]), true, true)
		var freshKey [32]byte
		rand.Read(freshKey[:])
		restored, err := target.db.NewWriter(auth.Evaluator, program, auth.Limits, freshKey, func(context.Context, storage.OwnerInvocation) (storage.OwnerChange, error) {
			t.Fatal("restoration invoked owner code")
			return storage.OwnerChange{}, storage.ErrDecision
		})
		if err != nil {
			t.Fatal(err)
		}
		trust := storage.RestoreHead{Stream: placement.Stream, Revision: pin.Revision, Envelope: head}
		plan := []backup.RemoteRevision{{Pin: pin, Approval: f.Approval, Agreement: agreement, Contacts: [2]p2p.Contact{contactB, contactC}}}
		restore := backup.FromProviders(a.host, plan, clock.Now)
		if i == 1 {
			// A stale but well-formed plan must leave a fresh writer paused.
			wrong := trust
			wrong.Envelope[0] ^= 1
			if err := restored.RestoreFrom(ctx, wrong, f.Readers[i], restore); !errors.Is(err, recovery.ErrCheckpoint) {
				t.Fatal("accepted the wrong independent head", err)
			}
			if _, err := restored.Apply(ctx, msg); !errors.Is(err, storage.ErrWriterStale) {
				t.Fatal("writer accepted work before recovery", err)
			}
			// The approved primary is now unreachable. Only C has a live route.
			b.stop(t, ctx)
		}
		if err = restored.RestoreFrom(ctx, trust, f.Readers[i], restore); err != nil {
			t.Fatal("restore remote checkpoint", err)
		}
		got, err := restored.Apply(ctx, msg)
		if err != nil || !got.Replayed || got.Event != pin.Event || got.Revision != pin.Revision || !bytes.Equal(got.Reply, local.Reply) {
			t.Fatal("restored journal lost replay", err)
		}
	}
	a.stop(t, ctx)
	a = openBackupPeer(t, ctx, dirA, false, true)
	a.start(t, ctx, client)
	writer = newWriter()
	session = begin(writer)
	expect(2)
	replay, err := writer.Apply(ctx, msg)
	if err != nil || !replay.Replayed || replay.Event != pin.Event || calls != 1 {
		t.Fatal("repeated owner invocation", err)
	}
	clock.Advance(30 * time.Second)
	if status, err := session.Status(ctx); err == nil || status.Confirmed || status.Copies != 0 {
		t.Fatal("expired backup still counted", err)
	}
	if _, err := backup.Fetch(ctx, a.host, c.host.Contact(), holdC, clock.Now); err == nil {
		t.Fatal("expired retrieval")
	}
	if err := backup.Replicate(ctx, session, a.host, c.host.Contact(), 3); err == nil {
		t.Fatal("expired replication")
	}
}
