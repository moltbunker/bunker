//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/appclient"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

// Four independent SQLite profiles, installed worker pairs, real Rust owner,
// authenticated listeners and a new cold reader. All share this Mac's clock.
// The signer exits and the requester stops before D fetches any bytes.
// No hosted service participates.
func TestSignedHandover(t *testing.T) {
	t.Run("fromC", func(t *testing.T) { exerciseHandover(t, 2) })
	t.Run("fromB", func(t *testing.T) { exerciseHandover(t, 1) })
	t.Run("loss", func(t *testing.T) { exerciseHandover(t, 0) })
}

func exerciseHandover(t *testing.T, survivor int) {
	ctx, cancel := context.WithTimeout(t.Context(), 110*time.Second)
	defer cancel()
	f, approve, closeOwner := fixtureWithOwner(t, true)
	v := f.verify(t)
	path, pin := localImage(t, "bunker-validator")
	worker, workerPin := localImage(t, "bunker-worker")
	var nodes [4]*transferNode
	for i := range nodes {
		nodes[i] = &transferNode{node: freshNode(t)}
	}
	a, b, c, d := nodes[0], nodes[1], nodes[2], nodes[3]
	cold := freshNode(t)
	intent, err := a.db.BeginIntent(ctx, "author", "deploy", v.PlanDigest(), f.approvalID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cut := time.UnixMilli(now.Add(25 * time.Second).UnixMilli())
	var services [4]*Serving
	for i, n := range nodes {
		mode := provider.ProviderOnly
		n.slot = slotFor(a.node, n.node, uint32(i+1), now)
		n.slot.Deployment, n.slot.Agent, n.slot.Release = intent.ID, f.pin.Agent, f.pin.Digest
		n.slot.Generation, n.slot.WorkerMemoryBytes = f.pin.Generation, 512<<20
		n.slot.EndsMS = now.Add(2 * time.Minute).UnixMilli()
		switch n {
		case a:
			mode = provider.Hybrid
			n.slot.EndsMS = cut.UnixMilli()
		case d:
			n.slot.Slot = 1
			n.slot.StartsMS = cut.UnixMilli()
		}
		replica := n.setupWithWorker(t, mode, v, path, pin, worker, workerPin)
		if err := n.db.AuthorizeRelease(ctx, f.parent.verify(t)); err != nil {
			t.Fatal(err)
		}
		if err := n.db.AuthorizeRelease(ctx, v); err != nil {
			t.Fatal(err)
		}
		n.ready, err = n.manager.ApproveProbe(n.slot, replica.Probe())
		if err != nil {
			t.Fatal("probe", i, err)
		}
		services[i], err = n.manager.ApproveServing(n.slot, replica)
		if err != nil {
			t.Fatal("serving", i, err)
		}
		n.serving, n.directory = services[i], services[i]
		if n == b || n == c {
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
	a.listen(t, source, b.id.Public(), c.id.Public(), d.id.Public())
	b.listen(t, services[1], a.id.Public(), cold.id.Public(), d.id.Public())
	c.listen(t, services[2], a.id.Public(), cold.id.Public(), d.id.Public())
	d.listen(t, nil, a.id.Public(), b.id.Public(), c.id.Public(), cold.id.Public())

	var selected [4]routing.SelectionMember
	var contacts []p2p.Contact
	for i, n := range nodes {
		local := n.host.Contact()
		contacts = append(contacts, local)
		endpoint, err := p2p.ReadinessEndpoint(f.pin.Network, local)
		if err != nil {
			t.Fatal(err)
		}
		selected[i] = routing.SelectionMember{Slot: n.slot, Endpoint: endpoint}
	}
	selection, err := routing.SelectHandover(v, intent.ID, selected)
	if err != nil || selection == [32]byte{} {
		t.Fatal("selection", err)
	}
	var leases [4]routing.LeaseEvidence
	plan := routing.Schedule{Release: f.pin, Plan: v.PlanDigest(), Deployment: intent.ID, ExpiresMS: d.slot.EndsMS}
	if survivor == 1 {
		// The approval, not the longer underlying leases, must end service.
		plan.ExpiresMS = cut.Add(8 * time.Second).UnixMilli()
	}
	for i, n := range nodes {
		n.refreshSample(t)
		n.reserve(t, a, intent)
		key := storage.LeaseIntent{Caller: "author", Deployment: intent.ID, PlanDigest: v.PlanDigest(), LeaseID: n.slot.ID}
		proposal, receipt, err := a.db.StageLease(ctx, key, nil)
		if err != nil || !bytes.Equal(receipt, n.receipt) {
			t.Fatal("read receipt", i, err)
		}
		leases[i] = routing.LeaseEvidence{Proposal: proposal, Receipt: receipt}
		plan.Members = append(plan.Members, routing.Member{Slot: n.slot, Endpoint: selected[i].Endpoint, Receipt: sha256.Sum256(receipt)})
		switch n {
		case a:
			if err := source.Stage(ctx, f.component); err != nil {
				t.Fatal(err)
			}
		case d:
			if err := n.transfer.Retain(ctx, n.host); !errors.Is(err, ErrDenied) {
				t.Fatal("legacy transfer", err)
			}
			if _, err := n.transfer.ApproveRetention(); err == nil {
				t.Fatal("standby counted as remote storage")
			}
		default:
			if err := n.transfer.Retain(ctx, n.host); err != nil {
				t.Fatal(err)
			}
		}
	}
	claims := collectClaims(t, nodes[:3])
	plan.IssuedMS = time.Now().UnixMilli()
	bad := leases
	bad[3] = bad[2]
	if _, err := routing.ReviewHandover(ctx, v, f.envelope, plan, bad, claims); err == nil {
		t.Fatal("wrong standby receipt")
	}
	missing := claims
	missing[1].Retained = routing.Observation{}
	if _, err := routing.ReviewHandover(ctx, v, f.envelope, plan, leases, missing); err == nil {
		t.Fatal("standby supplied retention vote")
	}
	review, err := routing.ReviewHandover(ctx, v, f.envelope, plan, leases, claims)
	if err != nil || review.ValidUntilMS() > cut.UnixMilli() {
		t.Fatal("review", err)
	}
	for _, claim := range review.Copies() {
		if claim.ReadyUntilMS == 0 || claim.Provider == d.slot.Provider {
			t.Fatal("wrong readiness count")
		}
	}
	digest := review.Digest()
	signed := approve(true, digest, review.Packet())
	closeOwner()
	const skew = 40 * time.Millisecond
	g, err := review.Approval(ctx, digest, signed, skew)
	if err != nil {
		t.Fatal("Rust authority approval", err)
	}
	if _, err := routing.Recover(ctx, v, digest, signed, time.Now()); err == nil {
		t.Fatal("legacy recovery accepted handover")
	}
	listing := p2p.PaperListing{Release: f.envelope, Activation: signed, Contacts: contacts}
	for i, n := range nodes[:3] {
		n.refreshSample(t)
		if err := n.db.PinActivation(ctx, f.pin, digest); err != nil {
			t.Fatal(err)
		}
		if err := services[i].Enable(ctx, n.ready, n.probe, g); err != nil {
			t.Fatal("enable", i, err)
		}
		if err := services[i].PublishListing(ctx, listing); err != nil {
			t.Fatal("directory", i, err)
		}
	}
	adjusted, err := routing.RecoverWithSkew(ctx, v, digest, signed, time.Now(), 2*skew)
	if err != nil {
		t.Fatal(err)
	}
	if err := services[1].Enable(ctx, b.ready, b.probe, adjusted); !errors.Is(err, ErrDenied) {
		t.Fatal("silently reused a different clock bound", err)
	}
	if err := errors.Join(a.host.Close(), a.manager.Close(), a.store.Close(), a.db.Shutdown(ctx), a.id.Close(), a.profile.Close()); err != nil {
		t.Fatal("owner offline", err)
	}
	if _, err := d.store.ReadRetained(ctx, v.Component(), v.Size()); err == nil {
		t.Fatal("standby cache not empty")
	}
	if err := d.transfer.PrefetchStandby(ctx, d.host, g, contacts[1:3]); err == nil {
		t.Fatal("missing local activation")
	}
	if err := d.transfer.AuthorizeStandby(ctx, c.host, g); !errors.Is(err, ErrDenied) {
		t.Fatal("standby accepted another listener", err)
	}
	if err := d.transfer.AuthorizeStandby(ctx, d.host, g); err != nil {
		t.Fatal(err)
	}
	if err := d.transfer.PrefetchStandby(ctx, d.host, g, contacts[:1]); !errors.Is(err, ErrDenied) {
		t.Fatal("unapproved source", err)
	}
	if _, err := services[2].Chunk(ctx, cold.id.Public(), f.pin.Digest, 0); !errors.Is(err, ErrDenied) {
		t.Fatal("wrong recipient", err)
	}
	sources := make([]p2p.Contact, 0, 2)
	for i := 1; i <= 2; i++ {
		if i == survivor {
			continue
		}
		n := nodes[i]
		if err := errors.Join(n.host.Close(), n.manager.Close()); err != nil {
			t.Fatal(err)
		}
		sources = append(sources, contacts[i])
	}
	d.refreshSample(t)
	if survivor == 0 {
		checkStandbyLoss(t, ctx, f, g, services[3], d, cold, sources, listing)
		return
	}
	live := nodes[survivor]
	live.refreshSample(t)
	sources = append(sources, contacts[survivor])
	if err := d.transfer.PrefetchStandby(ctx, d.host, g, sources); err != nil {
		t.Fatal("fallback", err)
	}
	got, err := d.store.ReadRetained(ctx, v.Component(), v.Size())
	if err != nil || !bytes.Equal(got, f.component) || d.transfer.checked.Load() {
		t.Fatal("invalid prefetched bytes or early execution", err)
	}
	resume := func() error {
		return services[3].Resume(ctx, d.transfer, g, plan.Members[3], contacts[3])
	}
	if !time.Now().Before(cut.Add(-skew)) || !errors.Is(resume(), ErrDenied) || services[3].PublishListing(ctx, listing) == nil {
		t.Fatal("expected blocked early activation")
	}
	reader, err := p2p.Start(ctx, cold.id, p2p.Config{Network: f.pin.Network, Enabled: true, OutboundOnly: true,
		Invited: []ed25519.PublicKey{contacts[survivor].PublicKey, contacts[3].PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	discover := func(seed int) routing.Grant {
		t.Helper()
		fetched, found, addresses, err := appclient.FetchPinnedWithSkew(ctx, reader, f.plan, f.pin, digest, contacts[seed:seed+1], skew)
		if err != nil || found != g || fetched.Pin() != v.Pin() || len(addresses) != 4 || !bytes.Equal(addresses[0].PublicKey, contacts[seed].PublicKey) {
			t.Fatal("cold lookup", seed, err)
		}
		return found
	}
	found := discover(survivor)
	if err := cold.db.AuthorizeRelease(ctx, f.parent.verify(t)); err != nil {
		t.Fatal(err)
	}
	if err := cold.db.AuthorizeRelease(ctx, v); err != nil {
		t.Fatal(err)
	}
	if err := cold.db.PinActivation(ctx, f.pin, digest); err != nil {
		t.Fatal(err)
	}
	name := "bunker://" + hex.EncodeToString(f.pin.Agent[:]) + "/paper-index"
	query := func(peers ...p2p.Contact) error {
		reply, err := appclient.Query(ctx, reader, cold.db, found, peers, name, "search", []byte("search"))
		if err == nil && string(reply) != "p002\np003" {
			t.Fatal("wrong search result")
		}
		return err
	}
	if err := query(contacts[3]); err == nil {
		t.Fatal("early standby query")
	}
	live.refreshSample(t)
	if err := query(contacts[3], contacts[survivor]); err != nil {
		t.Fatal("last live original", err)
	}
	if !time.Now().Before(cut.Add(-skew)) {
		t.Fatal("missed pre-handover window")
	}
	t.Log("verified early transfer, D refused, cold E read from the sole live original")
	canceled, stop := context.WithTimeout(ctx, 60*time.Millisecond)
	err = services[3].AwaitStandby(canceled, d.transfer, g, d.host)
	stop()
	if !errors.Is(err, context.DeadlineExceeded) || d.transfer.checked.Load() {
		t.Fatal("canceled wait", err)
	}
	d.refreshSample(t)
	done := make(chan error, 1)
	go func() { done <- services[3].AwaitStandby(ctx, d.transfer, g, d.host) }()
	samples := time.NewTicker(4 * time.Second)
	defer samples.Stop()
waiting:
	for {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case err := <-done:
			if err != nil || time.Now().Before(cut.Add(skew)) {
				t.Fatal("automatic standby activation", err)
			}
			break waiting
		case <-samples.C:
			d.refreshSample(t)
		}
	}
	if err := services[3].PublishListing(ctx, listing); err != nil {
		t.Fatal("standby directory", err)
	}
	if err := errors.Join(live.host.Close(), live.manager.Close()); err != nil {
		t.Fatal(err)
	}
	found = discover(3)
	if err := query(contacts[3]); err != nil {
		t.Fatal("D alone", err)
	}
	if err := d.transfer.PrefetchStandby(ctx, d.host, g, contacts[1:3]); !errors.Is(err, ErrDenied) {
		t.Fatal("already serving", err)
	}

	if survivor == 1 {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Until(time.UnixMilli(plan.ExpiresMS))):
		}
		d.refreshSample(t)
		if err := query(contacts[3]); !errors.Is(err, routing.ErrInvalid) {
			t.Fatal("expired client", err)
		}
		if err := services[3].PublishListing(ctx, listing); err == nil {
			t.Fatal("expired provider")
		}
	}
}

func checkStandbyLoss(t *testing.T, ctx context.Context, f fixtureRelease, g routing.Grant, s *Serving, d *transferNode, cold *node, sources []p2p.Contact, listing p2p.PaperListing) {
	t.Helper()
	v := f.verify(t)
	if err := d.transfer.PrefetchStandby(ctx, d.host, g, sources); err == nil {
		t.Fatal("unavailable sources produced bytes")
	}
	if _, err := d.store.ReadRetained(ctx, v.Component(), v.Size()); err == nil {
		t.Fatal("committed empty cache")
	}
	if err := s.AwaitStandby(ctx, d.transfer, g, d.host); err == nil || d.transfer.checked.Load() {
		t.Fatal("armed standby without retained bytes")
	}
	reader, err := p2p.Start(ctx, cold.id, p2p.Config{Network: f.pin.Network, Enabled: true, OutboundOnly: true,
		Invited: []ed25519.PublicKey{sources[0].PublicKey, sources[1].PublicKey, d.id.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	contacts := listing.Contacts[1:]
	if _, _, _, err := appclient.FetchPinnedWithSkew(ctx, reader, f.plan, f.pin, g.Digest(), contacts, g.Uncertainty()); !errors.Is(err, appclient.ErrUnavailable) {
		t.Fatal("no surviving directory", err)
	}
	if err := cold.db.AuthorizeRelease(ctx, f.parent.verify(t)); err != nil {
		t.Fatal(err)
	}
	if err := cold.db.AuthorizeRelease(ctx, v); err != nil {
		t.Fatal(err)
	}
	if err := cold.db.PinActivation(ctx, f.pin, g.Digest()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(time.Until(time.UnixMilli(d.slot.StartsMS).Add(g.Uncertainty()))):
	}
	d.refreshSample(t)
	if err := s.Resume(ctx, d.transfer, g, g.Members()[3], d.host.Contact()); err == nil || s.current.Load() != nil {
		t.Fatal("served absent bytes")
	}
	name := "bunker://" + hex.EncodeToString(f.pin.Agent[:]) + "/paper-index"
	if _, err := appclient.Query(ctx, reader, cold.db, g, contacts, name, "search", []byte("search")); !errors.Is(err, appclient.ErrUnavailable) {
		t.Fatal("expected unavailable", err)
	}
}
