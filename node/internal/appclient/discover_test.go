//go:build darwin || linux

package appclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

func testContact(i byte) p2p.Contact {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{i}, ed25519.SeedSize))
	return p2p.Contact{
		PublicKey: key.Public().(ed25519.PublicKey),
		Addrs: []string{
			fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", 3000+int(i)),
			fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", 4000+int(i)),
		},
	}
}

func TestApprovedContacts(t *testing.T) {
	list := []p2p.Contact{testContact(1), testContact(2), testContact(3)}
	var members []routing.Member
	for _, c := range list {
		endpoint, err := p2p.ReadinessEndpoint("research", c)
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, routing.Member{
			Slot: peer.LeaseSlot{Provider: [32]byte(c.PublicKey)}, Endpoint: endpoint,
		})
	}
	for i, order := range [][3]int{{0, 1, 2}, {1, 0, 2}, {2, 0, 1}} {
		seed := cloneContact(list[i])
		slices.Reverse(seed.Addrs)
		got, err := approvedContacts("research", members, seed, list)
		if err != nil || len(got) != 3 {
			t.Fatal("responder rejected", err)
		}
		for j, k := range order {
			if !bytes.Equal(got[j].PublicKey, list[k].PublicKey) || !slices.Equal(got[j].Addrs, list[k].Addrs) {
				t.Fatal("wrong fallback order")
			}
			got[j].PublicKey[0] ^= 1
			got[j].Addrs[0] = ""
			if [32]byte(list[k].PublicKey) != members[k].Slot.Provider || list[k].Addrs[0] == "" {
				t.Fatal("returned contacts share mutable input")
			}
		}
	}
	deny := func(network string, slots []routing.Member, seed p2p.Contact, contacts []p2p.Contact) {
		t.Helper()
		if got, err := approvedContacts(network, slots, seed, contacts); got != nil || !errors.Is(err, routing.ErrInvalid) {
			t.Fatal("unapproved listing", err)
		}
	}
	deny("other", members, list[0], list)
	deny("research", members[:2], list[0], list)
	deny("research", members, list[0], list[:2])
	deny("research", members, list[0], append(slices.Clone(list), testContact(4)))
	deny("research", members, testContact(4), list)
	deny("research", members, p2p.Contact{}, list)
	subset := cloneContact(list[0])
	subset.Addrs = subset.Addrs[:1]
	deny("research", members, subset, list)
	deny("research", members, list[0], []p2p.Contact{list[1], list[0], list[2]})
	deny("research", members, list[0], []p2p.Contact{list[0], list[1], list[1]})
	changed := slices.Clone(members)
	changed[2].Slot.Provider = members[1].Slot.Provider
	deny("research", changed, list[0], list)
	for _, addr := range []string{"", "/ip4/127.0.0.1/tcp/6001", "/dns4/invalid.test/tcp/1"} {
		contacts := slices.Clone(list)
		contacts[2] = cloneContact(contacts[2])
		contacts[2].Addrs[0] = addr
		deny("research", members, list[0], contacts)
	}
}

func TestDiscoveryRejectsMissingAuthority(t *testing.T) {
	ctx := t.Context()
	seeds := []p2p.Contact{testContact(1)}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := Discover(canceled, nil, nil, manifest.Plan{}, release.Pin{}, [32]byte{}, seeds); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, _, _, err := FetchPinned(canceled, nil, manifest.Plan{}, release.Pin{}, [32]byte{}, seeds); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, _, err := Discover(ctx, &p2p.Host{}, nil, manifest.Plan{}, release.Pin{}, [32]byte{}, seeds); !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("missing database", err)
	}
	plan, verified := checkpointFixture(t)
	pin, expected := verified.Pin(), [32]byte{42}
	deny := func(p release.Pin, activation [32]byte, hints []p2p.Contact, want error) {
		t.Helper()
		v, g, contacts, err := FetchPinned(ctx, &p2p.Host{}, plan, p, activation, hints)
		if !errors.Is(err, want) || contacts != nil || g != (routing.Grant{}) || v.Pin() != (release.Pin{}) {
			t.Fatal("unexpected candidate", err)
		}
	}
	deny(pin, expected, seeds, p2p.ErrDisabled)
	deny(pin, expected, nil, routing.ErrInvalid)
	deny(pin, expected, make([]p2p.Contact, 4), routing.ErrInvalid)
	deny(pin, pin.Digest, seeds, routing.ErrInvalid)
	deny(pin, [32]byte{}, seeds, routing.ErrInvalid)
	for _, alter := range []func(*release.Pin){
		func(p *release.Pin) { p.Agent = [32]byte{} },
		func(p *release.Pin) { p.Owner = [32]byte{} },
		func(p *release.Pin) { p.Digest = [32]byte{} },
		func(p *release.Pin) { p.Generation = 0 },
		func(p *release.Pin) { p.Generation = math.MaxUint64 },
		func(p *release.Pin) { p.Network = "other" },
	} {
		wrong := pin
		alter(&wrong)
		deny(wrong, expected, seeds, routing.ErrInvalid)
	}
}

// A disposable approved record exercises the actual SQLite checkpoint.
// These bytes never reach a worker or pass as an active paper release.
func checkpointFixture(t *testing.T) (manifest.Plan, release.Verified) {
	t.Helper()
	raw, err := os.ReadFile("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := manifest.ParseYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{25}, ed25519.SeedSize))
	now := time.Now()
	r := release.Review{
		Owner: [32]byte(owner.Public().(ed25519.PublicKey)), Agent: [32]byte{1},
		Generation: 1, Evidence: [32]byte{2}, Issued: now.Unix(), Expires: now.Unix() + 60,
	}
	body, err := release.ForReview(t.Context(), plan, r, []byte{0, 'a', 's', 'm', 13, 0, 1, 0})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := records.Seal(owner, body)
	if err != nil {
		t.Fatal(err)
	}
	pin := release.Pin{Network: plan.Network.Alias, Owner: r.Owner, Agent: r.Agent, Generation: r.Generation, Digest: sha256.Sum256(body)}
	v, err := release.Verify(t.Context(), plan, pin, envelope, now)
	if err != nil {
		t.Fatal(err)
	}
	return plan, v
}

func TestOfflineDiscoveryNeverEnrollsTrust(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id, err := peer.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer id.Close()
	// No listeners or invitations. Every seed is rejected before any dial.
	h, err := p2p.Start(ctx, id, p2p.Config{Network: "research", Enabled: true, OutboundOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	plan, v := checkpointFixture(t)
	pin, expected := v.Pin(), [32]byte{42}
	seeds := []p2p.Contact{{}, testContact(1), testContact(1)}
	if _, _, err := Discover(ctx, h, nil, plan, pin, expected, seeds); !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("missing database fell back to enrollment", err)
	}
	candidate, g, got, err := FetchPinned(ctx, h, plan, pin, expected, seeds)
	if !errors.Is(err, ErrUnavailable) || candidate.Pin() != (release.Pin{}) || g != (routing.Grant{}) || got != nil {
		t.Fatal("offline enrollment", err)
	}
	deny := func(want error) {
		t.Helper()
		g, got, err := Discover(ctx, h, db, plan, pin, expected, seeds)
		if !errors.Is(err, want) || g != (routing.Grant{}) || got != nil {
			t.Fatal("unexpected discovery", err)
		}
	}
	deny(release.ErrInvalid)
	if err := db.AuthorizeRelease(ctx, v); err != nil {
		t.Fatal(err)
	}
	deny(release.ErrInvalid)
	if err := db.PinActivation(ctx, pin, expected); err != nil {
		t.Fatal(err)
	}
	deny(routing.ErrInvalid)
	if local, err := db.PeerPin(ctx); err != nil || local != nil {
		t.Fatal("discovery enrolled a peer", err)
	}
	if err := db.BindPeer(ctx, id.Public()); err != nil {
		t.Fatal(err)
	}
	deny(ErrUnavailable)
	otherDir := t.TempDir()
	if err := os.Chmod(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}
	otherID, err := peer.LoadOrCreate(otherDir)
	if err != nil {
		t.Fatal(err)
	}
	defer otherID.Close()
	otherHost, err := p2p.Start(ctx, otherID, p2p.Config{Network: "research", Enabled: true, OutboundOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer otherHost.Close()
	if _, _, err := Discover(ctx, otherHost, db, plan, pin, expected, seeds); !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("mismatched local identity", err)
	}
	if err := db.RevokeRelease(ctx, pin); err != nil {
		t.Fatal(err)
	}
	deny(release.ErrInvalid)
}
