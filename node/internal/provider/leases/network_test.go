//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

func beginFixture(ctx context.Context, db *storage.Store) (storage.Intent, error) {
	// SHA-256 of the normalized public plan, distinct from the artifact hash.
	raw, err := hex.DecodeString("a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f")
	if err != nil {
		return storage.Intent{}, err
	}
	approval := sha256.Sum256([]byte("synthetic-public-approval"))
	return db.BeginIntent(ctx, "author", "deploy", [32]byte(raw), hex.EncodeToString(approval[:]))
}

func TestLeaseDestination(t *testing.T) {
	local := p2p.Contact{PublicKey: testkit.NewSigner(t).Public}
	remote := p2p.Contact{PublicKey: testkit.NewSigner(t).Public,
		Addrs: []string{"/ip4/127.0.0.1/tcp/9001", "/ip4/127.0.0.1/udp/9001/quic-v1"}}
	s := Slot{Network: "research", Requester: [32]byte(local.PublicKey), Provider: [32]byte(remote.PublicKey)}
	expected, err := p2p.ReadinessEndpoint(s.Network, remote)
	if err != nil {
		t.Fatal(err)
	}
	selected, endpoint, err := leaseDestination(s, local, remote)
	if err != nil || endpoint != expected {
		t.Fatal("remote selection", err)
	}
	remote.PublicKey[0] ^= 1
	remote.Addrs[0] = "/ip4/127.0.0.1/tcp/9002"
	if got, err := p2p.ReadinessEndpoint(s.Network, selected); err != nil || got != expected {
		t.Fatal("caller changed the selected endpoint", err)
	}
	for _, invalid := range []p2p.Contact{
		remote,
		{PublicKey: append(bytes.Clone(selected.PublicKey), 0), Addrs: selected.Addrs},
		{PublicKey: selected.PublicKey, Addrs: append(slices.Clone(selected.Addrs), remote.Addrs[0])},
		{PublicKey: selected.PublicKey, Addrs: []string{string(make([]byte, 65))}},
	} {
		if c, digest, err := leaseDestination(s, local, invalid); !errors.Is(err, ErrDenied) ||
			c.PublicKey != nil || c.Addrs != nil || digest != [32]byte{} {
			t.Fatal("invalid destination returned", err)
		}
	}
}

func TestHybridRequesterEndpoint(t *testing.T) {
	ctx := t.Context()
	a := freshNode(t)
	intent, err := beginFixture(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	s := slotFor(a, a, 1, time.Now())
	s.Deployment = intent.ID
	conf := configure(t, a, provider.Hybrid, time.Now, s)
	m := openManager(t, conf)
	h, err := p2p.Start(ctx, a.id, p2p.Config{Enabled: true, Network: s.Network,
		Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Advertiser: conf.Advertiser, Leases: m})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	offer, err := conf.Advertiser.Local(ctx)
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := h.ProposeLease(s, offer)
	if err != nil {
		t.Fatal(err)
	}
	key := storage.LeaseIntent{Caller: "author", Deployment: intent.ID, LeaseID: s.ID, PlanDigest: intent.Digest}
	current, stale := h.Contact(), h.Contact()
	stale.Addrs[0] = "/ip4/127.0.0.1/tcp/9001"
	if stale.Addrs[0] == current.Addrs[0] {
		stale.Addrs[0] = "/ip4/127.0.0.1/tcp/9002"
	}
	// Even a contact matching the requested pin must match the bound listener.
	old := key
	old.Endpoint, err = p2p.ReadinessEndpoint(s.Network, stale)
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := Submit(ctx, h, a.db, old, stale, s, proposal); !errors.Is(err, ErrDenied) || receipt != nil {
		t.Fatal("stale port accepted", err)
	}
	if _, _, err := a.db.StageLease(ctx, key, nil); !errors.Is(err, storage.ErrIntentMissing) {
		t.Fatal("stale port staged", err)
	}
	if rows, err := a.db.HeldLeases(ctx, time.Now().UnixMilli()); err != nil || len(rows) != 0 || conf.Capacity.Stats().ActiveJobs != 0 {
		t.Fatal("stale port reserved capacity", err)
	}
	receipt, err := Submit(ctx, h, a.db, key, current, s, proposal)
	if err != nil {
		t.Fatal(err)
	}
	if cached, err := Submit(ctx, h, a.db, old, stale, s, nil); !errors.Is(err, ErrDenied) || cached != nil {
		t.Fatal("cached receipt returned for stale port", err)
	}
	if cached, err := Submit(ctx, h, a.db, key, current, s, nil); err != nil || !bytes.Equal(cached, receipt) {
		t.Fatal("valid retry lost original receipt", err)
	}
	if rows, err := a.db.HeldLeases(ctx, time.Now().UnixMilli()); err != nil || len(rows) != 1 ||
		!bytes.Equal(rows[0].Receipt, receipt) || conf.Capacity.Stats().ActiveJobs != 2 {
		t.Fatal("retry changed the reservation", err)
	}
}

func TestPlacementOneLocalTwoRemote(t *testing.T) {
	ctx := t.Context()
	a, b, c := freshNode(t), freshNode(t), freshNode(t)
	peers := []*node{a, b, c}
	intent, err := beginFixture(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var hosts []*p2p.Host
	var configs []Config
	var slots []Slot
	for i, target := range peers {
		mode := provider.ProviderOnly
		listen := []string{"/ip4/127.0.0.1/tcp/0"}
		invited := []ed25519.PublicKey{a.id.Public()}
		if i == 0 {
			mode = provider.Hybrid
			invited = []ed25519.PublicKey{b.id.Public(), c.id.Public()}
		} else if i == 1 {
			listen = []string{"/ip4/127.0.0.1/udp/0/quic-v1"}
		}
		s := slotFor(a, target, uint32(i+1), now)
		s.Deployment = intent.ID
		conf := configure(t, target, mode, time.Now, s)
		m := openManager(t, conf)
		host, err := p2p.Start(ctx, target.id, p2p.Config{Enabled: true, Network: s.Network, Invited: invited,
			Listen: listen, Advertiser: conf.Advertiser, Leases: m})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := host.Close(); err != nil {
				t.Error(err)
			}
		})
		hosts = append(hosts, host)
		configs = append(configs, conf)
		slots = append(slots, s)
	}
	for i, host := range hosts {
		s := slots[i]
		var offer provider.SignedOffer
		if i == 0 {
			offer, err = configs[i].Advertiser.Local(ctx)
		} else {
			offer, err = hosts[0].QueryOffer(ctx, host.Contact())
		}
		if err != nil {
			t.Fatal(err)
		}
		proposal, err := hosts[0].ProposeLease(s, offer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hosts[1].ProposeLease(s, offer); !errors.Is(err, p2p.ErrDenied) {
			t.Fatal("provider-only requester", err)
		}
		if i > 0 {
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			if _, err := hosts[0].RequestLease(canceled, host.Contact(), s, proposal); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		}
		key := storage.LeaseIntent{Caller: "author", Deployment: intent.ID, LeaseID: s.ID, PlanDigest: intent.Digest}
		acks := make(chan []byte, 3)
		var group sync.WaitGroup
		for range cap(acks) {
			group.Go(func() {
				receipt, err := Submit(ctx, hosts[0], a.db, key, host.Contact(), s, proposal)
				if err != nil {
					t.Error(err)
					return
				}
				acks <- receipt
			})
		}
		group.Wait()
		close(acks)
		receipt := <-acks
		if _, err := peer.VerifyLease(s, proposal, receipt, time.Now()); err != nil {
			t.Fatal("mutual acceptance", err)
		}
		for other := range acks {
			if !bytes.Equal(other, receipt) {
				t.Fatal("conflicting retry")
			}
		}
		if cached, err := Submit(ctx, hosts[0], a.db, key, host.Contact(), s, nil); err != nil || !bytes.Equal(cached, receipt) {
			t.Fatal("requester cache", err)
		}
		intent, err = a.db.InspectIntent(ctx, "author", intent.ID)
		if err != nil {
			t.Fatal(err)
		}
		if configs[i].Capacity.Stats().ActiveJobs != 2 {
			t.Fatal("duplicate worker slots")
		}
		rows, err := peers[i].db.HeldLeases(ctx, time.Now().UnixMilli())
		if err != nil || len(rows) != 1 || !bytes.Equal(rows[0].Receipt, receipt) || !bytes.Equal(rows[0].Proposal, proposal) {
			t.Fatal("inconsistent provider journal", err)
		}
		if _, err := hosts[0].QueryOffer(ctx, host.Contact()); i > 0 && err == nil {
			t.Fatal("full provider advertised")
		}
	}
	if !slices.Equal(intent.Leases, []string{"lease-1", "lease-2", "lease-3"}) || intent.Phase != "pending" {
		t.Fatal("unexpected deployment")
	}
	if hosts[0].Stats().Connections != 2 || hosts[1].Stats().Connections != 1 || hosts[2].Stats().Connections != 1 {
		t.Fatal("unexpected peer connections")
	}
}

func TestRequesterRecoveryAfterLostAnswer(t *testing.T) {
	ctx := t.Context()
	a, b := freshNode(t), freshNode(t)
	intent, err := beginFixture(ctx, a.db)
	if err != nil {
		t.Fatal(err)
	}
	s := slotFor(a, b, 1, time.Now())
	s.Deployment = intent.ID
	conf := configure(t, b, provider.ProviderOnly, time.Now, s)
	m := openManager(t, conf)
	base := p2p.Config{Enabled: true, Network: s.Network, Listen: []string{"/ip4/127.0.0.1/tcp/0"}}
	seller := base
	seller.Invited = []ed25519.PublicKey{a.id.Public()}
	seller.Advertiser = conf.Advertiser
	seller.Leases = m
	target, err := p2p.Start(ctx, b.id, seller)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	client := base
	client.Invited = []ed25519.PublicKey{b.id.Public()}
	host, err := p2p.Start(ctx, a.id, client)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	offer, err := host.QueryOffer(ctx, target.Contact())
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := host.ProposeLease(s, offer)
	if err != nil {
		t.Fatal(err)
	}
	key := storage.LeaseIntent{Caller: "author", Deployment: intent.ID, LeaseID: s.ID, PlanDigest: intent.Digest}
	if _, _, err := a.db.StageLease(ctx, key, proposal); err != nil {
		t.Fatal(err)
	}
	lost, err := host.RequestLease(ctx, target.Contact(), s, proposal)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate requester death after the remote commit, before journaling the response.
	dir := a.profile.Dir()
	if err := errors.Join(host.Close(), a.db.Close(), a.id.Close(), a.profile.Close()); err != nil {
		t.Fatal(err)
	}
	a = openNode(t, dir)
	host, err = p2p.Start(ctx, a.id, client)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	if _, err := Submit(ctx, host, a.db, key, target.Contact(), s, nil); err != nil {
		t.Fatal(err)
	}
	raw, receipt, err := a.db.StageLease(ctx, key, nil)
	if err != nil || !bytes.Equal(lost, receipt) || !bytes.Equal(raw, proposal) {
		t.Fatal("inconsistent recovery", err)
	}
	restored, err := a.db.InspectIntent(ctx, "author", intent.ID)
	if err != nil || !slices.Equal(restored.Leases, []string{s.ID}) || restored.Revision != 2 || conf.Capacity.Stats().ActiveJobs != 2 {
		t.Fatal("duplicate or lost commitment", err)
	}
	if _, err := a.db.CancelIntent(ctx, "author", intent.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := Submit(ctx, host, a.db, key, target.Contact(), s, nil); !errors.Is(err, storage.ErrIntentConflict) {
		t.Fatal("cancelled retry", err)
	}
}
