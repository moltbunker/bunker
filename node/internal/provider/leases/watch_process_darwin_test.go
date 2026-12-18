//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

// Capture a real accepted proposal and independently sign a second one
// using the disposable test identities. This models contradictory signers.
// The honest provider's reservation manager never admits the second lease.
func conflictingClaims(t *testing.T, a, b *transferNode, intent storage.Intent) routing.Conflict {
	t.Helper()
	var pair routing.Conflict
	slot := b.slot
	raw, receipt, err := a.db.StageLease(t.Context(), storage.LeaseIntent{Caller: "author", Deployment: intent.ID, PlanDigest: intent.Digest, LeaseID: slot.ID}, nil)
	if err != nil || !bytes.Equal(b.receipt, receipt) {
		t.Fatal("read accepted proposal", err)
	}
	pair[0] = routing.LeaseClaim{Proposal: raw, Receipt: receipt}
	now := time.Now()
	ack, err := peer.VerifyLease(slot, raw, receipt, now)
	if err != nil {
		t.Fatal(err)
	}
	request, err := peer.OpenLeaseRequest(raw, slot.Requester[:])
	if err != nil {
		t.Fatal(err)
	}
	offer, err := peer.VerifyOffer(request.Offer, slot.Network, slot.Provider[:], slot.Requester[:], request.Nonce, time.UnixMilli(ack.AcceptedMS))
	if err != nil {
		t.Fatal(err)
	}
	offer.Nonce[0] ^= 1
	offer.IssuedMS, offer.ExpiresMS = now.UnixMilli(), now.Add(time.Second).UnixMilli()
	signed, err := b.id.SignOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	pair[1].Proposal, err = a.id.ProposeLease(slot, signed, offer.Nonce, now)
	if err != nil {
		t.Fatal(err)
	}
	pair[1].Receipt, err = b.id.AcceptLease(slot, pair[1].Proposal, now)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func newWatchReader(t *testing.T) *stageProcess {
	t.Helper()
	dir := privateDir(t)
	reader := &stageProcess{dir: dir, profile: filepath.Join(dir, "client")}
	reader.start(t, nil, "", "")
	reader.stop(t)
	return reader
}

// Use separate CLI processes with the signing authority and A offline.
func (reader *stageProcess) checkWatchedReader(t *testing.T, f fixtureRelease, listing p2p.PaperListing, digest [32]byte, pair routing.Conflict, b, c *transferNode) {
	t.Helper()
	profile, key := reader.profile, reader.key
	dir, encode := reader.dir, hex.EncodeToString
	record := func(name string, values ...[]byte) string {
		var raw []byte
		for _, v := range values {
			raw = append(raw, encode(v)...)
			raw = append(raw, '\n')
		}
		return stageFile(t, filepath.Join(dir, name), raw, 0600)
	}
	pin := f.pin
	activation := encode(digest[:])
	genesis, history := f.history(t)
	flags := []string{"--network", pin.Network, "--reader-plan", local(t, "paper-index.yaml"), "--reader-owner", encode(pin.Owner[:]),
		"--reader-agent", encode(pin.Agent[:]), "--reader-generation", strconv.FormatUint(pin.Generation, 10),
		"--reader-release", encode(pin.Digest[:]), "--reader-release-approval", record("release.hex", listing.Release),
		"--reader-activation", activation, "--reader-activation-approval", record(reader.generation+"-activation.hex", listing.Activation),
		"--reader-genesis", genesis, "--reader-history", history}
	for _, remote := range listing.Contacts {
		pub := encode(remote.PublicKey)
		flags = append(flags, "--invite", pub)
		for _, addr := range remote.Addrs {
			flags = append(flags, "--reader-seed", pub+"@"+addr)
		}
	}
	desktop := os.Getenv("BUNKER_TEST_WATCH_DESKTOP") == "1"
	if desktop {
		flags = append(flags, "--desktop-availability")
	}
	watcher1, key1 := readerProfile(t)
	watcher2, key2 := readerProfile(t)
	observer, key3 := readerProfile(t)
	allowed := append(flags, "--invite", encode(key1), "--reader-watcher", encode(key1), "--invite", encode(key2), "--reader-watcher", encode(key2), "--invite", encode(key3))
	reader.start(t, allowed, "/ip4/127.0.0.1/tcp/0", "")
	report := func(watcher, ordinal, expected, observation string, values ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		args := []string{"report-watch", "--profile", watcher, "--reader", encode(key) + "@" + reader.contact.Addrs[0], "--activation", expected, "--member", ordinal}
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunkerd"), append(args, values...)...)
		cmd.Dir, cmd.Env, cmd.WaitDelay = dir, []string{}, time.Second
		out, err := cmd.Output()
		if observation == "" {
			exit, ok := err.(*exec.ExitError)
			if !ok || ctx.Err() != nil || len(out) != 0 || !bytes.Contains(exit.Stderr, []byte("watch_delivery_uncertain")) {
				t.Fatal("unapproved report", err)
			}
			return
		}
		var result struct {
			Observation string
			Reported    bool
		}
		if err != nil || json.Unmarshal(out, &result) != nil || result.Observation != observation || !result.Reported {
			t.Fatal("watch report", observation, err)
		}
	}
	read := func(id, lookup, serving, quarantined, deferred string) {
		t.Helper()
		b.refreshSample(t)
		c.refreshSample(t)
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		uri := "bunker://" + encode(pin.Agent[:]) + "/paper-index@" + encode(pin.Digest[:])
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), "query-public", uri, "search", "search",
			"--profile", profile, "--generation", reader.generation, "--activation", activation, "--public", "--id", id, "--timeout", "10s")
		cmd.Dir, cmd.Env, cmd.WaitDelay = dir, []string{}, time.Second
		out, err := cmd.Output()
		var got map[string]string
		if err != nil || json.Unmarshal(out, &got) != nil || got["reply"] != "p002\np003" || got["request_id"] != id || got["activation_sha256"] != activation {
			t.Fatal("watched read", id, err)
		}
		out, err = reader.runAvailability(t, false, reader.generation)
		var a availabilityRow
		if err != nil || json.Unmarshal(out, &a) != nil || a.Reader == nil {
			t.Fatal("watched availability", err)
		}
		a.checkRead(t, "answered", lookup, serving, serving)
		if names(a.Reader.Quarantined) != quarantined || names(a.Reader.Deferred) != deferred {
			t.Fatal("incorrect local route decision", id, names(a.Reader.Quarantined), names(a.Reader.Deferred))
		}
		if id == "recovered" && desktop {
			reader.checkAvailabilityDesktop(t, a)
		}
	}
	// A really is offline. The reader independently checks its signed listener
	// set. Two reporters have a stale address for B, which is still available.
	stale := listing.Contacts[0].Addrs[0]
	bKey := encode(b.id.Public())
	read("offline", "AB", "B", "", "")
	report(watcher1, "1", activation, "unreachable", "--probe", encode(listing.Contacts[0].PublicKey)+"@"+stale)
	for _, w := range []string{watcher1, watcher2} {
		report(w, "2", activation, "unreachable", "--probe", bKey+"@"+stale)
	}
	read("rechecked", "B", "B", "", "A")
	proof := record("conflict.hex", pair[0].Proposal, pair[0].Receipt, pair[1].Proposal, pair[1].Receipt)
	evidence := []string{"--provider", bKey, "--evidence", proof, "--share-with", encode(key)}
	report(observer, "2", activation, "", evidence...)
	report(watcher1, "2", encode(pin.Digest[:]), "", evidence...)
	read("untrusted", "B", "B", "", "A")
	report(watcher1, "2", activation, "conflict", evidence...)
	report(watcher2, "2", activation, "conflict", evidence...)
	read("excluded", "C", "C", "B", "A")
	reader.crash(t)
	// No watchers or cached observations on restart. A is retried, B stays
	// excluded based on its proof, and C still answers the public request.
	reader.start(t, flags, reader.contact.Addrs[0], "")
	read("recovered", "AC", "C", "B", "")
	reader.stop(t)
	t.Log("watchers: A offline, stale reports left B serving, verified conflict selected C through reader crash")
}
