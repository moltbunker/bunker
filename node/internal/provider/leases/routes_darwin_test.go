//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/appclient"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/storage"
)

// A peer may answer a directory request correctly and then withhold an
// application reply. Leave the authenticated transport and directory intact.
type stalledDocument struct {
	p2p.PaperService
	received atomic.Bool
}

func (s *stalledDocument) QueryPaper(ctx context.Context, requester []byte, req p2p.PaperRequest) ([]byte, error) {
	if req.Route == "document" && string(req.Input) == "p001" {
		s.received.Store(true)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.PaperService.QueryPaper(ctx, requester, req)
}

func TestSignedApplicationRoutes(t *testing.T) {
	ctx := t.Context()
	f, approve, closeOwner := fixtureWithOwner(t, true)
	v := f.verify(t)
	path, pin := localImage(t, "bunker-validator")
	worker, workerPin := localImage(t, "bunker-worker")
	a, b, c := &transferNode{node: freshNode(t)}, &transferNode{node: freshNode(t)}, &transferNode{node: freshNode(t)}
	e := freshNode(t)
	// Only the public transport key is needed for the provider invitation.
	cold := freshNode(t)
	profile, cliKey := readerProfile(t)
	watched := newWatchReader(t)
	intent, err := a.db.BeginIntent(ctx, "author", "deploy", v.PlanDigest(), f.approvalID)
	if err != nil {
		t.Fatal(err)
	}
	nodes := []*transferNode{a, b, c}
	now := time.Now()
	services := make([]*Serving, len(nodes))
	for i, n := range nodes {
		mode := provider.ProviderOnly
		if n == a {
			mode = provider.Hybrid
		}
		n.slot = slotFor(a.node, n.node, uint32(i+1), now)
		// Include enough time for two complete probe rounds and expiry.
		n.slot.EndsMS = now.Add(2 * time.Minute).UnixMilli()
		n.slot.Deployment, n.slot.Agent, n.slot.Release = intent.ID, f.pin.Agent, f.pin.Digest
		n.slot.Generation = f.pin.Generation
		n.slot.WorkerMemoryBytes = 512 << 20
		replica := n.setupWithWorker(t, mode, f.verify(t), path, pin, worker, workerPin)
		if err := n.db.AuthorizeRelease(ctx, f.parent.verify(t)); err != nil {
			t.Fatal(err)
		}
		if err := n.db.AuthorizeRelease(ctx, f.verify(t)); err != nil {
			t.Fatal(err)
		}
		n.ready, err = n.manager.ApproveProbe(n.slot, replica.Probe())
		if err != nil {
			t.Fatal(err)
		}
		services[i], err = n.manager.ApproveServing(n.slot, replica)
		if err != nil {
			t.Fatal(err)
		}
		n.serving = services[i]
		n.directory = services[i]
		if i == 0 {
			if _, err := n.transfer.ApproveRetention(); err == nil {
				t.Fatal("hybrid self-retention")
			}
		} else {
			n.retention, err = n.transfer.ApproveRetention()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	source, err := a.transfer.Source("author", []Slot{b.slot, c.slot})
	if err != nil {
		t.Fatal(err)
	}
	a.listen(t, source, b.id.Public(), c.id.Public(), e.id.Public())
	stall := &stalledDocument{PaperService: b.serving}
	b.serving = stall
	b.listen(t, nil, a.id.Public(), e.id.Public(), cold.id.Public(), cliKey, watched.key)
	c.listen(t, nil, a.id.Public(), e.id.Public(), cold.id.Public(), cliKey, watched.key)
	a.reserve(t, a, intent)
	if err := source.Stage(ctx, f.component); err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes[1:] {
		n.reserve(t, a, intent)
		if _, raw, err := a.host.ProbeRetention(ctx, n.host.Contact(), n.slot, n.receipt); err == nil || len(raw) > 0 {
			t.Fatal("retention before validation")
		}
		if err := n.transfer.Retain(ctx, n.host); err != nil {
			t.Fatal(err)
		}
	}
	conflict := conflictingClaims(t, a, b, intent)
	restart := func() {
		dir, addresses, slot := a.profile.Dir(), a.host.Contact().Addrs, a.slot
		if err := errors.Join(a.host.Close(), a.manager.Close(), a.store.Close(), a.db.Shutdown(ctx), a.id.Close(), a.profile.Close()); err != nil {
			t.Fatal("stop requester", err)
		}
		*a = transferNode{node: openNode(t, dir), slot: slot, listeners: addresses}
		replica := a.setupWithWorker(t, provider.Hybrid, f.verify(t), path, pin, worker, workerPin)
		if a.cfg.Capacity.Stats().ActiveJobs != 2 {
			t.Fatal("lost hybrid reservation")
		}
		a.ready, err = a.manager.ApproveProbe(a.slot, replica.Probe())
		if err != nil {
			t.Fatal(err)
		}
		services[0], err = a.manager.ApproveServing(a.slot, replica)
		if err != nil {
			t.Fatal(err)
		}
		a.serving, a.directory = services[0], services[0]
		source, err = a.transfer.Source("author", []Slot{b.slot, c.slot})
		if err != nil {
			t.Fatal(err)
		}
		_, a.receipt, err = a.db.StageLease(ctx, storage.LeaseIntent{Caller: "author", Deployment: intent.ID, PlanDigest: v.PlanDigest(), LeaseID: a.slot.ID}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = source.Stage(ctx, f.component); err != nil {
			t.Fatal("revalidate cache", err)
		}
		a.listen(t, source, b.id.Public(), c.id.Public(), e.id.Public())
	}
	plan, digest, signed, original := authorizeRoutes(t, f, approve, nodes, services, restart)
	closeOwner()
	verify := func() routing.Grant {
		t.Helper()
		grant, err := routing.Verify(ctx, f.verify(t), plan, digest, signed, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return grant
	}

	client, err := p2p.Start(ctx, e.id, p2p.Config{Network: f.pin.Network, Enabled: true, OutboundOnly: true,
		Invited: []ed25519.PublicKey{a.id.Public(), b.id.Public(), c.id.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := e.db.AuthorizeRelease(ctx, f.parent.verify(t)); err != nil {
		t.Fatal(err)
	}
	if err := e.db.AuthorizeRelease(ctx, f.verify(t)); err != nil {
		t.Fatal(err)
	}
	name := "bunker://" + hex.EncodeToString(f.pin.Agent[:]) + "/paper-index"
	pinned := name + "@" + hex.EncodeToString(f.pin.Digest[:])
	grant := verify()
	verifyActivationCLI(t, f, grant, signed)
	key := p2p.PaperKey{Agent: f.pin.Agent, Release: f.pin.Digest, Generation: f.pin.Generation, Activation: digest}
	listing := p2p.PaperListing{Release: f.envelope, Activation: signed, Contacts: []p2p.Contact{a.host.Contact(), b.host.Contact(), c.host.Contact()}}
	if services[1].PublishListing(ctx, listing) == nil {
		t.Fatal("directory before activation")
	}
	query := func(uri, route, body string, peers ...*transferNode) ([]byte, error) {
		t.Helper()
		var hints []p2p.Contact
		for _, n := range peers {
			hints = append(hints, n.host.Contact())
		}
		return appclient.Query(ctx, client, e.db, grant, hints, uri, route, []byte(body))
	}
	for _, uri := range []string{name, pinned} {
		if _, err := query(uri, "search", "search", b); !errors.Is(err, release.ErrInvalid) {
			t.Fatal("missing local activation pin", err)
		}
	}
	if err := e.db.PinActivation(ctx, f.pin, digest); err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{name, pinned} {
		if _, err := query(uri, "search", "search", b); !errors.Is(err, appclient.ErrUnavailable) {
			t.Fatal("provider served before activation", err)
		}
	}
	for i, n := range nodes {
		if i > 0 {
			if err := services[i].Enable(ctx, n.ready, n.probe, verify()); err == nil {
				t.Fatal("missing provider approval")
			}
		}
		if err := n.db.PinActivation(ctx, f.pin, digest); err != nil {
			t.Fatal(err)
		}
		other := runtime.NewPaperReplica(worker, workerPin, privateDir(t), n.cfg.Capacity)
		if _, err := n.manager.ApproveServing(n.slot, other); !errors.Is(err, ErrDenied) {
			t.Fatal("accepted a different serving installation", err)
		}
		if _, err := n.manager.ApproveProbe(n.slot, other.Probe()); !errors.Is(err, ErrDenied) {
			t.Fatal("accepted a different probe installation", err)
		}
		substitute := runtime.NewPaperValidator(path, pin, privateDir(t), n.cfg.Capacity)
		if _, err := n.manager.Transfer(n.slot, v, n.store, substitute); !errors.Is(err, ErrDenied) {
			t.Fatal("accepted a different validator", err)
		}
		if err := services[i].Enable(ctx, n.ready, n.probe, verify()); err != nil {
			t.Fatal("enable", err)
		}
	}
	if _, err := client.LookupPaper(ctx, b.host.Contact(), key); err == nil {
		t.Fatal("implicit directory publication")
	}
	for i, service := range services {
		nodes[i].refreshSample(t)
		substituted := cloneListing(listing)
		substituted.Contacts[1], substituted.Contacts[2] = substituted.Contacts[2], substituted.Contacts[1]
		if service.PublishListing(ctx, substituted) == nil {
			t.Fatal("substituted endpoint")
		}
		altered := cloneListing(listing)
		altered.Activation[42] ^= 1
		if service.PublishListing(ctx, altered) == nil {
			t.Fatal("bad activation signature")
		}
		snapshot := cloneListing(listing)
		if err := service.PublishListing(ctx, snapshot); err != nil {
			t.Fatal("authorize listing", err)
		}
		clear(snapshot.Release)
		clear(snapshot.Activation)
		clear(snapshot.Contacts[0].PublicKey)
		clear(snapshot.Contacts[0].Addrs)
	}
	for _, attack := range []string{name + "?route=control", name + "/../status", name + "@" + hex.EncodeToString(digest[:])} {
		if _, err := query(attack, "search", "search", b); !errors.Is(err, routing.ErrInvalid) {
			t.Fatal("accepted invalid URI", err)
		}
	}
	if _, err := query(name, "/bunker/research/probe/1.0.0", "", b); !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("control route", err)
	}
	if _, err := query(pinned, "search", string(make([]byte, paper.MaxInput+1)), b); !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("oversized input", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := appclient.Query(canceled, client, e.db, grant, []p2p.Contact{b.host.Contact()}, name, "search", nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel", err)
	}

	expect := func(uri, route, body, want string, peers ...*transferNode) {
		t.Helper()
		for _, n := range peers {
			n.refreshSample(t)
		}
		got, err := query(uri, route, body, peers...)
		if err != nil || !bytes.Equal(got, []byte(want)) {
			t.Fatal("application query", route, err)
		}
	}
	expect(name, "search", "search", "p002\np003", a)
	contacts := []p2p.Contact{b.host.Contact(), c.host.Contact()}
	if err := a.host.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.db.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	watched.checkWatchedReader(t, f, listing, digest, conflict, b, c)
	// Reopen without contacting the owner or refreshing any proofs.
	restored, err := storage.Open(ctx, a.profile.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restored.RecoverLaunch(ctx, "author", intent.ID, v, digest); err != nil || !bytes.Equal(got, signed) {
		t.Fatal("reopen launch", err)
	}
	if _, err := restored.CancelIntent(ctx, "author", intent.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := restored.RecoverLaunch(ctx, "author", intent.ID, v, digest); err == nil || len(got) != 0 {
		t.Fatal("canceled launch")
	}
	if err := restored.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	// This client has no cached route or open connection at origin shutdown.
	// It knows the public plan, independent commitments, invited peer keys
	// and one seed address. Fetch both signed records over that connection.
	if err := cold.db.CheckRelease(ctx, f.pin); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("unexpected cold client checkpoint", err)
	}
	reader, err := p2p.Start(ctx, cold.id, p2p.Config{Network: f.pin.Network, Enabled: true, OutboundOnly: true,
		Invited: []ed25519.PublicKey{contacts[0].PublicKey, contacts[1].PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	b.refreshSample(t)
	if _, _, err := appclient.Discover(ctx, reader, cold.db, f.plan, f.pin, digest, contacts[:1]); err == nil {
		t.Fatal("unapproved discovery")
	}
	fetched, schedule, discovered, err := appclient.FetchPinned(ctx, reader, f.plan, f.pin, digest, contacts[:1])
	if err != nil || schedule != grant || len(discovered) != 3 || !bytes.Equal(discovered[0].PublicKey, b.id.Public()) {
		t.Fatal("signed discovery", err)
	}
	if _, err := appclient.Query(ctx, reader, cold.db, schedule, discovered, name, "search", []byte("search")); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("network enrolled local trust", err)
	}
	if err := cold.db.AuthorizeRelease(ctx, f.parent.verify(t)); err != nil {
		t.Fatal(err)
	}
	if err := cold.db.AuthorizeRelease(ctx, fetched); err != nil {
		t.Fatal(err)
	}
	if err := cold.db.PinActivation(ctx, f.pin, digest); err != nil {
		t.Fatal(err)
	}
	b.refreshSample(t)
	c.refreshSample(t)
	first, err := appclient.Query(ctx, reader, cold.db, schedule, discovered, name, "search", []byte("search"))
	if err != nil || string(first) != "p002\np003" {
		t.Fatal("first client connection after origin shutdown", err)
	}
	expect(name, "search", "search", "p002\np003", b)
	expect(pinned, "document", "p002", "Encrypted search", c)
	expect(name, "document", "p003", "Distributed search for agents", b)
	expect(pinned, "search", "search", "p002\np003", c)
	if _, err := query(name, "document", "p999", b, c); !errors.Is(err, paper.ErrMissing) {
		t.Fatal("missing document should have its own outcome", err)
	}
	// A signed approval issued before recovery and a listing with refreshed
	// launch evidence must agree on the same release and schedule.
	openReader := func(approval []byte, seeds []p2p.Contact) (*appclient.Reader, error) {
		return appclient.OpenReader(ctx, reader, cold.db, appclient.ReaderConfig{
			Plan: f.plan, Pin: f.pin, Activation: digest, ReleaseApproval: f.envelope, ActivationApproval: approval, Seeds: seeds,
			Genesis: f.parent.pin.Digest, History: [][]byte{f.parent.envelope},
		})
	}
	errBad := func(approval []byte, seeds []p2p.Contact) {
		t.Helper()
		if r, err := openReader(approval, seeds); err == nil || r != nil {
			t.Fatal("unexpected reader enrollment")
		}
		if !errors.Is(cold.db.CheckReader(ctx, f.pin, digest), release.ErrInvalid) {
			t.Fatal("failed reader attempt changed trust")
		}
	}
	errBad(original[:len(original)-1], contacts)
	errBad(original, []p2p.Contact{contacts[0], contacts[0]})
	errBad(original, listing.Contacts[:1])
	changed := cloneListing(listing)
	changed.Contacts[1].Addrs = changed.Contacts[2].Addrs
	errBad(original, changed.Contacts[1:])
	seeds := cloneListing(listing).Contacts[1:]
	outbound, err := openReader(original, seeds)
	if err != nil {
		t.Fatal("authorize read only", err)
	}
	clear(seeds[0].PublicKey)
	clear(seeds[1].Addrs)
	b.refreshSample(t)
	c.refreshSample(t)
	bounded, end := context.WithTimeout(ctx, 6*time.Second)
	document, err := outbound.Query(bounded, pinned, "document", []byte("p001"), digest)
	end()
	if err != nil || !stall.received.Load() || string(document) != "A portable agent runtime" {
		t.Fatal("failover after withheld document", stall.received.Load(), err)
	}
	if err := cold.db.RevokeReader(ctx, f.pin, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := outbound.Query(ctx, pinned, "document", []byte("p002"), digest); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("reader ignored revocation", err)
	}
	if err := b.db.RevokeRelease(ctx, f.pin); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.LookupPaper(ctx, contacts[0], key); err == nil {
		t.Fatal("revoked directory")
	}
	c.refreshSample(t)
	schedule, discovered, err = appclient.Discover(ctx, reader, cold.db, f.plan, f.pin, digest, contacts)
	if err != nil || len(discovered) != 3 || !bytes.Equal(discovered[0].PublicKey, c.id.Public()) {
		t.Fatal("surviving directory", err)
	}
	if _, err := query(pinned, "search", "search", b); !errors.Is(err, appclient.ErrUnavailable) {
		t.Fatal("revoked provider", err)
	}
	expect(pinned, "search", "search", "p002\np003", b, c)
	if err := b.host.Close(); err != nil {
		t.Fatal(err)
	}
	c.refreshSample(t)
	survivor, err := appclient.Query(ctx, reader, cold.db, schedule, discovered, pinned, "document", []byte("p002"))
	if err != nil || string(survivor) != "Encrypted search" {
		t.Fatal("single survivor", err)
	}
	if c.cfg.Capacity.Stats().ActiveJobs != 2 {
		t.Fatal("leaked worker on survivor")
	}
	restartProvider, stopProvider := resumeProviderCLI(t, c, f, digest, listing, cliKey, worker, path)
	checkReaderCLI(t, profile, f, digest, original, contacts, pinned, restartProvider)
	stopProvider()
	if err := e.db.RevokeRelease(ctx, f.pin); err != nil {
		t.Fatal(err)
	}
	if _, err := query(name, "document", "p002", c); !errors.Is(err, release.ErrInvalid) {
		t.Fatal("revoked client", err)
	}
	if b.cfg.Capacity.Stats().ActiveJobs != 2 || c.cfg.Capacity.Stats().ActiveJobs != 0 {
		t.Fatal("leaked worker or unreleased in-process hold")
	}
}
