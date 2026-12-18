//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

// Interrupt slot 3 only after its first chunk was received and verified.
// Count authorized source reads, ignoring requests before the requester
// had a chance to persist the provider's receipt.
type heldChunk struct {
	*Source
	remote  [32]byte
	prefix  atomic.Int32
	paused  atomic.Bool
	release atomic.Bool
}

func (s *heldChunk) Chunk(ctx context.Context, key []byte, digest [32]byte, index uint32) ([]byte, error) {
	part, err := s.Source.Chunk(ctx, key, digest, index)
	if err != nil || !bytes.Equal(key, s.remote[:]) {
		return part, err
	}
	if index == 0 {
		s.prefix.Add(1)
	} else if !s.release.Load() {
		s.paused.Store(true)
		return nil, context.Canceled
	}
	return part, nil
}

// The requester owns a local test scheduler and real signed public input.
// Both invited remote providers are ordinary daemon subprocesses with live
// Mac telemetry. No test code opens their profile databases or their keys.
func TestDaemonPlacement(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	f, approve, closeOwner := fixtureWithOwner(t, true)
	v := f.verify(t)
	worker, workerPin := localImage(t, "bunker-worker")
	validator, validatorPin := localImage(t, "bunker-validator")
	b, c := newStageProcess(t, f, worker, validator), newStageProcess(t, f, worker, validator)
	a, intent, caller := requesterFromCLI(t, f)
	profile, cliKey := readerProfile(t)
	var err error
	now := time.Now()
	var slots [3]Slot
	for i, key := range [][]byte{a.id.Public(), b.key, c.key} {
		s := slotFor(a.node, a.node, uint32(i+1), now)
		s.EndsMS = now.Add(3 * time.Minute).UnixMilli()
		s.Provider = [32]byte(key)
		s.Deployment, s.Agent, s.Release, s.Generation = intent.ID, f.pin.Agent, f.pin.Digest, f.pin.Generation
		s.WorkerMemoryBytes = 512 << 20
		slots[i] = s
	}

	b.stage(t, slots[1])
	c.stage(t, slots[2])
	a.slot = slots[0]
	replica := a.setupWithWorker(t, provider.Hybrid, v, validator, validatorPin, worker, workerPin)
	must(a.db.AuthorizeRelease(ctx, f.parent.verify(t)))
	must(a.db.AuthorizeRelease(ctx, v))
	a.ready, err = a.manager.ApproveProbe(a.slot, replica.Probe())
	must(err)
	service, err := a.manager.ApproveServing(a.slot, replica)
	must(err)
	a.serving, a.directory = service, service
	src, err := a.transfer.Source(caller, slots[1:])
	must(err)
	source := &heldChunk{Source: src, remote: slots[2].Provider}
	a.listen(t, source, b.key, c.key, cliKey)
	contacts := []p2p.Contact{a.host.Contact(), b.contact, c.contact}
	checkRequesterRestart := lockPlacementCLI(t, a, f, intent, slots, contacts)
	a.reserveFor(t, a, intent, caller)
	must(source.Stage(ctx, f.component))
	var requests, receipts [3][]byte
	for i := 1; i <= 2; i++ {
		slot, remote := slots[i], contacts[i]
		offer, err := a.host.QueryOffer(ctx, remote)
		must(err)
		if offer.Offer.Capacity.MaxJobs != 2 || offer.Offer.Capacity.MemoryBytes != 1<<30 {
			t.Fatal("provider headroom")
		}
		// Even the invited requester cannot change an approved local decision.
		other := slot
		other.Job += "-other"
		altered, err := a.host.ProposeLease(other, offer)
		must(err)
		if reply, err := a.host.RequestLease(ctx, remote, other, altered); err == nil || len(reply) != 0 {
			t.Fatal("accepted substituted job")
		}
		requests[i], err = a.host.ProposeLease(slot, offer)
		must(err)
		key := storage.LeaseIntent{Caller: caller, Deployment: intent.ID, LeaseID: slot.ID, PlanDigest: v.PlanDigest()}
		receipts[i], err = Submit(ctx, a.host, a.db, key, remote, slot, requests[i])
		must(err)
		if _, err := a.host.QueryOffer(ctx, remote); err == nil {
			t.Fatal("offered occupied slot")
		}
	}
	until, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	for !source.paused.Load() {
		select {
		case <-until.Done():
			t.Fatal("second chunk was never requested")
		case <-time.After(25 * time.Millisecond):
		}
	}

	if _, _, err := a.host.ProbeRetention(ctx, c.contact, slots[2], receipts[2]); err == nil {
		t.Fatal("acknowledged partial cache")
	}
	c.crash(t)
	must(a.host.Disconnect(c.key))
	source.release.Store(true)
	c.stage(t, slots[2])
	a.refreshSample(t)
	// Reopen the original authorized connection. No new offer or slot.
	replay, err := a.host.RequestLease(ctx, contacts[2], slots[2], requests[2])
	must(err)
	if !bytes.Equal(replay, receipts[2]) {
		t.Fatal("changed acceptance after crash")
	}
	var claims [3]routing.Claims
	for _, i := range []int{2, 1} {
		slot, remote := slots[i], contacts[i]
		await, cancel := context.WithTimeout(ctx, 12*time.Second)
		for {
			p, raw, err := a.host.ProbeRetention(await, remote, slot, receipts[i])
			if err == nil {
				must(peer.VerifyRetention(p, raw, time.Now()))
				claims[i].Retained = routing.Observation{Probe: p, Signed: raw}
				break
			}
			select {
			case <-await.Done():
				cancel()
				t.Fatal("no retention proof", i, err)
			case <-time.After(200 * time.Millisecond):
			}
		}
		cancel()
	}
	if source.prefix.Load() != 1 {
		t.Fatal("lost verified prefix", source.prefix.Load())
	}
	a.checkProbe(t, a)
	claims[0].Ready = routing.Observation{Probe: a.probe, Signed: a.readyReply}
	for i := 1; i <= 2; i++ {
		p, raw, err := a.host.ProbeReadiness(ctx, contacts[i], slots[i], receipts[i])
		must(err)
		reply, err := peer.VerifyReadiness(p, raw, time.Now())
		must(err)
		if string(reply) != "p002\np003" {
			t.Fatal("wrong readiness answer")
		}
		claims[i].Ready = routing.Observation{Probe: p, Signed: raw}
	}
	schedule := routing.Schedule{Release: f.pin, Plan: v.PlanDigest(), Deployment: intent.ID, IssuedMS: time.Now().UnixMilli(), ExpiresMS: a.slot.EndsMS}
	for i, slot := range slots {
		p := claims[i].Ready.Probe
		schedule.Members = append(schedule.Members, routing.Member{Slot: slot, Receipt: p.Receipt, Endpoint: p.Endpoint})
	}

	payload, err := routing.Payload(v, schedule)
	must(err)
	digest := sha256.Sum256(payload)
	review, err := a.db.ReviewLaunch(ctx, caller, v, f.envelope, schedule, claims)
	must(err)
	packet, err := a.db.PrepareLaunch(ctx, caller, review, digest)
	must(err)
	signed := approve(true, digest, packet)
	grant, err := review.Approval(ctx, digest, signed)
	must(err)
	must(a.db.CommitLaunch(ctx, caller, review, digest, signed))
	closeOwner()
	a.refreshSample(t)
	must(service.Enable(ctx, a.ready, a.probe, grant))
	listing := p2p.PaperListing{Release: f.envelope, Activation: signed, Contacts: contacts}
	must(service.PublishListing(ctx, listing))
	request := func(i int) p2p.PaperRequest {
		return p2p.PaperRequest{Agent: f.pin.Agent, Release: f.pin.Digest, Generation: f.pin.Generation, Activation: digest,
			Endpoint: schedule.Members[i].Endpoint, Route: "search", Input: []byte("search")}
	}
	for i := 1; i <= 2; i++ {
		if reply, err := a.host.QueryPaper(ctx, contacts[i], request(i)); err == nil || len(reply) != 0 {
			t.Fatal("served during staging")
		}
	}
	// End the authority and requester lifetimes before first remote serving.
	must(errors.Join(a.host.Close(), a.manager.Close(), a.store.Close(), a.db.Shutdown(ctx), a.id.Close(), a.profile.Close()))
	for _, s := range []*stageProcess{b, c} {
		checkProviderActivity(t, s.dir, s.profile, s.generation, "STATE_READY", 2)
	}
	b.stop(t)
	c.stop(t)
	// Recovery never enrolls a new digest. The exact local decision is
	// required independently even after the owner has signed the schedule.
	b.serve(t, listing, digest, cliKey, "", false)
	c.serve(t, listing, digest, cliKey, slots[1].ID, false)
	b.serve(t, listing, digest, cliKey, slots[1].ID, true)
	c.serve(t, listing, digest, cliKey, slots[2].ID, true)

	client := openNode(t, profile)
	host, err := p2p.Start(ctx, client.id, p2p.Config{Network: f.pin.Network, Enabled: true, OutboundOnly: true, Invited: []ed25519.PublicKey{b.key, c.key}})
	must(err)
	t.Cleanup(func() { _ = host.Close() })
	for i := 1; i <= 2; i++ {
		got, err := host.QueryPaper(ctx, contacts[i], request(i))
		must(err)
		if string(got) != "p002\np003" {
			t.Fatal("wrong activated provider result", i)
		}
		if _, err := host.QueryOffer(ctx, contacts[i]); err == nil {
			t.Fatal("activated provider offered second placement")
		}
	}
	must(errors.Join(host.Close(), client.db.Shutdown(ctx), client.id.Close(), client.profile.Close()))
	checkProviderActivity(t, b.dir, b.profile, b.generation, "STATE_READY", 2)
	b.stop(t)
	uri := "bunker://" + hex.EncodeToString(f.pin.Agent[:]) + "/paper-index@" + hex.EncodeToString(f.pin.Digest[:])
	checkReaderCLI(t, profile, f, digest, signed, contacts[1:], uri, func() {
		c.crash(t)
		c.serve(t, listing, digest, cliKey, "", true)
	})
	checkProviderActivity(t, c.dir, c.profile, c.generation, "STATE_READY", 2)
	c.checkDesktop(t)
	c.stop(t)
	checkRequesterRestart()
}

// This test deliberately opens the stopped profile to distinguish a failed
// start from a failed start that also invalidated a previously trusted head.
func TestDaemonStageCapacity(t *testing.T) {
	ctx := t.Context()
	f, _, closeOwner := fixtureWithOwner(t, true)
	closeOwner()
	worker, _ := localImage(t, "bunker-worker")
	validator, _ := localImage(t, "bunker-validator")
	b := newStageProcess(t, f, worker, validator)
	origin := freshNode(t)
	known := openNode(t, b.profile)
	if err := known.db.AuthorizeRelease(ctx, f.parent.verify(t)); err != nil {
		t.Fatal(err)
	}
	closeProfile := func(n *node) {
		t.Helper()
		if err := errors.Join(n.db.Shutdown(ctx), n.id.Close(), n.profile.Close()); err != nil {
			t.Fatal(err)
		}
	}
	slot := slotFor(origin, known, 2, time.Now())
	slot.Agent, slot.Release, slot.Generation = f.pin.Agent, f.pin.Digest, f.pin.Generation
	slot.WorkerMemoryBytes = 512 << 20
	closeProfile(known)
	for _, field := range []string{"disk", "traffic"} {
		over := slot
		if field == "disk" {
			over.StorageBytes = (256 << 20) + 1
		} else {
			over.TrafficBytesPerSecond++
		}
		b.tryStage(t, over, "provider_capacity_unavailable")
		prior := openNode(t, b.profile)
		if err := prior.db.CheckRelease(ctx, f.parent.pin); err != nil {
			t.Fatal("replaced head despite inadequate capacity", field, err)
		}
		closeProfile(prior)
	}
}
