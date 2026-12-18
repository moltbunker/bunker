//go:build integration && darwin

package mailbox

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

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

type node struct {
	p    *profile.Profile
	id   *peer.Identity
	db   *storage.Store
	host *p2p.Host
}

func (n *node) close(t testing.TB) {
	t.Helper()
	if n.p == nil {
		return
	}
	if n.host != nil {
		need(t, n.host.Close())
	}
	need(t, n.db.Close())
	need(t, n.id.Close())
	need(t, n.p.Close())
	*n = node{}
}

func boot(t testing.TB, dir string, restart bool) *node {
	t.Helper()
	lock, load, open := profile.Open, peer.LoadOrCreate, storage.Open
	if restart {
		lock, load, open = profile.OpenExisting, peer.LoadExisting, storage.OpenExisting
	}
	p, err := lock(dir)
	need(t, err)
	n := &node{p: p}
	n.id, err = load(p.Dir())
	need(t, err)
	n.db, err = open(t.Context(), p.Dir())
	need(t, err)
	t.Cleanup(func() { n.close(t) })
	return n
}

func (n *node) start(t testing.TB, ctx context.Context, f fixture, listener string) {
	t.Helper()
	s := f.c.Slot
	cfg := p2p.Config{Network: s.Network, Enabled: true, OutboundOnly: true, Invited: []ed25519.PublicKey{s.Providers[0][:], s.Providers[1][:]}}
	if listener != "" {
		capacity, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 1 << 30, TrafficBytesPerSecond: 1 << 20})
		need(t, err)
		ad, err := provider.New(provider.Config{Network: s.Network, Mode: provider.ProviderOnly,
			Terms: provider.Terms{Limits: manifest.Limits{InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20, FuelPerEvent: 10000000, WallMS: 1000, ParallelEvents: 2},
				WorkerMemoryBytes: 128 << 20, RetentionSeconds: 28800}}, n.id, capacity, f.auth.Clock.Now)
		need(t, err)
		relay, err := NewRelay(n.db, n.id, f.auth.Clock, s)
		need(t, err)
		cfg = p2p.Config{Network: s.Network, Enabled: true, Listen: []string{listener}, Invited: []ed25519.PublicKey{s.Uploader[:], s.Collector[:]}, Advertiser: ad, Mailbox: relay}
	}
	h, err := p2p.Start(ctx, n.id, cfg)
	need(t, err)
	n.host = h
}

func TestOfflineMailboxRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	var seed [32]byte
	rand.Read(seed[:])
	f := newFixture(t, seed)
	root := t.TempDir()
	dir := func(id string) string { return filepath.Join(root, id) }
	e, a := boot(t, dir("e"), false), boot(t, dir("a"), false)
	b, c := boot(t, dir("b"), false), boot(t, dir("c"), false)
	s := &f.c.Slot
	s.Uploader, s.Collector = policy.Key(e.id.Public()), policy.Key(a.id.Public())
	s.Providers = [2]policy.Key{policy.Key(b.id.Public()), policy.Key(c.id.Public())}
	// The separate trusted controller retains the last signed head and
	// encrypted events. No journal key or database is copied into A.
	prior := openStore(t, dir("prior"), false)
	original := f.owner(t, prior)
	program := storage.InboxProgram{Agent: f.c.Agent, RecipientBox: f.c.RecipientBox}
	anchor := f.auth.Evaluator.Anchor()
	scope := program.Scope(anchor.Network, anchor.Owner, anchor.Audience)
	permit := testkit.NewRecovery(t, seed, anchor, scope, f.c.Agent, program.Program().Release, program.Program().Schema)
	var links []recovery.Link
	var priorWire []byte
	var firstChannel Channel
	previous := recovery.Genesis(scope.Destination)
	for _, id := range []string{"earlier-1", "earlier-2"} {
		slot := f
		rand.Read(slot.c.Slot.Token[:])
		source := slot.sender(t, e.db)
		need(t, source.Queue(ctx, id, start+30, []byte("original event")))
		object := queued(t, source)
		if len(links) == 0 {
			priorWire, firstChannel = object.Wire, slot.c
		}
		writer, err := original.WithChannel(slot.c)
		need(t, err)
		commit, err := writer.ProcessReceipt(ctx, object.Wire, f.auth.Grants)
		need(t, err)
		pin := recovery.Pin{Revision: commit.Revision, Event: commit.Event, Previous: previous, Authority: permit.Digest}
		draft, err := original.Checkpoints().FreezeCheckpoint(ctx, pin, permit.Approval)
		need(t, err)
		encrypted, err := original.Checkpoints().SignCheckpoint(ctx, pin, permit.Approval, draft, permit.Signer)
		need(t, err)
		links = append(links, recovery.Link{Pin: pin, Object: encrypted, Approval: permit.Approval})
		previous = sha256.Sum256(encrypted.Signature)
	}
	trusted := storage.RestoreHead{Stream: scope.Destination, Revision: 2, Envelope: previous}
	need(t, prior.Shutdown(ctx))
	rand.Read(f.journal[:])
	a.close(t)
	const tcp = "/ip4/127.0.0.1/tcp/0"
	const quic = "/ip4/127.0.0.1/udp/0/quic-v1"
	b.start(t, ctx, f, tcp)
	c.start(t, ctx, f, quic)
	e.start(t, ctx, f, "")
	sender := f.sender(t, e.db)
	body := bytes.Repeat([]byte("private inbox canary"), MaxBody/20)
	need(t, sender.Queue(ctx, logicalID, start+30, body))
	outbound := queued(t, sender)
	var first Stored
	for i, n := range []*node{b, c, b} {
		dst := n.host.Contact()
		stored, err := sender.Store(ctx, e.host, dst)
		need(t, err)
		if stored.Provider != policy.Key(n.id.Public()) || stored.Response {
			t.Fatal("wrong storage receipt")
		}
		if i == 0 {
			first = stored
		}
		if i == 2 {
			proof := s.readback(dst.PublicKey, p2p.MailboxRequest{Action: p2p.MailboxPut, Challenge: stored.Challenge})
			if proof.Verify(outbound.Wire, first.Signature) == nil {
				t.Fatal("stale receipt")
			}
		}
		if _, err = sender.Confirm(ctx, stored.Signature); !errors.Is(err, ErrEnvelope) {
			t.Fatal("storage counted as processing")
		}
		raw, err := n.db.ReadMailbox(ctx, storage.MailboxRelay, s.StorageKey())
		need(t, err)
		if !bytes.Equal(raw, outbound.Wire) || bytes.Contains(raw, body[:20]) || bytes.Contains(raw, []byte(logicalID)) ||
			bytes.Contains(raw, outbound.Message.Digest[:]) || bytes.Contains(raw, f.c.Agent[:]) {
			t.Fatal("relay saw private metadata or wrong ciphertext")
		}
	}
	if _, err := sender.Confirmed(ctx); !errors.Is(err, storage.ErrMailboxMissing) {
		t.Fatal("offline owner confirmed")
	}
	// E has a valid transport invitation, but only A may fetch the submission.
	var challenge [32]byte
	rand.Read(challenge[:])
	if _, err := e.host.ExchangeMailbox(ctx, b.host.Contact(), p2p.MailboxRequest{Action: p2p.MailboxRead, Slot: s.Token, Challenge: challenge},
		func(context.Context) error { return nil }); err == nil {
		t.Fatal("uploader collected mail")
	}
	e.close(t)
	b.close(t)
	c.close(t)
	t.Log("A offline, E stored twice on B and once on C, no processing confirmation")
	// Independent stores, transports and identities reopen. E stays closed
	// across both owner commits and the return relay writes.
	b, c = boot(t, dir("b"), true), boot(t, dir("c"), true)
	b.start(t, ctx, f, tcp)
	c.start(t, ctx, f, quic)
	a = boot(t, dir("a"), true)
	a.start(t, ctx, f, "")
	o := f.owner(t, a.db)
	if err := o.Checkpoints().Restore(ctx, storage.RestoreHead{}, links, permit.Readers[0]); !errors.Is(err, storage.ErrWriterStale) {
		t.Fatal("unknown head accepted", err)
	}
	if _, err := o.Collect(ctx, a.host, c.host.Contact(), f.auth.Grants); !errors.Is(err, storage.ErrWriterStale) {
		t.Fatal("sensitive write without known head", err)
	}
	need(t, o.Checkpoints().Restore(ctx, trusted, links, permit.Readers[0]))
	priorOwner, err := o.WithChannel(firstChannel)
	need(t, err)
	replayed, err := priorOwner.ProcessReceipt(ctx, priorWire, f.auth.Grants)
	if err != nil || !replayed.Replayed || replayed.Revision != 1 || replayed.Event != links[0].Pin.Event {
		t.Fatal("prior message processed twice", err)
	}
	for _, n := range []*node{c, b} {
		rev, err := o.Collect(ctx, a.host, n.host.Contact(), f.auth.Grants)
		if err != nil || rev != 3 {
			t.Fatal("commit", rev, err)
		}
		stored, err := o.ReturnReceipt(ctx, a.host, n.host.Contact())
		if err != nil || !stored.Response {
			t.Fatal("store receipt", err)
		}
	}
	a.close(t)
	b.close(t)
	t.Log("A restored two signed revisions and committed both pending deliveries at revision 3 while E was offline")
	e = boot(t, dir("e"), true)
	e.start(t, ctx, f, "")
	sender = f.sender(t, e.db)
	if !bytes.Equal(queued(t, sender).Wire, outbound.Wire) {
		t.Fatal("sender lost retained copy")
	}
	got, err := sender.FetchReceipt(ctx, e.host, c.host.Contact())
	need(t, err)
	if got.Revision != 3 || got.ID != logicalID || got.Digest != sha256.Sum256(body) {
		t.Fatal("wrong revision or commitment")
	}
	if _, err = e.db.ReadMailbox(ctx, storage.MailboxOutbound, s.Token); !errors.Is(err, storage.ErrMailboxMissing) {
		t.Fatal("copy still pending")
	}
	if retry, err := sender.FetchReceipt(ctx, e.host, c.host.Contact()); err != nil || retry != got {
		t.Fatal("confirmation replay", err)
	}
	f.auth.Clock.Advance(120 * time.Second)
	if _, err = sender.FetchReceipt(ctx, e.host, c.host.Contact()); !errors.Is(err, ErrInactive) {
		t.Fatal("expired slot", err)
	}
	e.close(t)
	e = boot(t, dir("e"), true)
	if restored, err := f.sender(t, e.db).Confirmed(ctx); err != nil || restored != got {
		t.Fatal("lost proof after restart", err)
	}
	t.Log("E verified the owner's receipt via C with A and B offline and retained proof across restart")
}
