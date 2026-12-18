//go:build integration && (darwin || linux)

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
)

func leaseBackoffClient(t *testing.T, life context.Context, seller *peer.Identity) (*Host, peer.LeaseSlot, []byte) {
	t.Helper()
	buyer := identity(t)
	h, err := Start(life, buyer, Config{Enabled: true, Network: "offers", OutboundOnly: true, Invited: []ed25519.PublicKey{seller.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	var ready atomic.Bool
	ready.Store(true)
	ad := offerFixture(t, seller, provider.ProviderOnly, &ready)
	offer, err := ad.Issue(t.Context(), buyer.Public(), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	slot := peer.LeaseSlot{
		Network: "offers", Provider: [32]byte(seller.Public()), Requester: [32]byte(buyer.Public()),
		Agent: [32]byte{1}, Release: [32]byte{2}, Deployment: "dep-0123456789abcdef0123456789abcdef",
		Job: "standby", ID: "lease-d", Slot: 1, Generation: 1,
		StartsMS: now.Add(30 * time.Second).UnixMilli(), EndsMS: now.Add(time.Minute).UnixMilli(),
		Limits: offer.Offer.Terms.Limits, WorkerMemoryBytes: offer.Offer.Terms.WorkerMemoryBytes,
		StorageBytes: 1 << 20, TrafficBytesPerSecond: 1 << 20, Privacy: "public", Cancellation: peer.ReleaseRule,
	}
	proposal, err := h.ProposeLease(slot, offer)
	if err != nil {
		t.Fatal(err)
	}
	return h, slot, proposal
}

// Exercise the actual transport's address penalties without a listener
// or a dial. The local virtual clock does not change libp2p globals.
func TestLeaseDialCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		life, stop := context.WithCancel(t.Context())
		defer stop()
		seller := identity(t)
		h, slot, proposal := leaseBackoffClient(t, life, seller)
		remote := Contact{PublicKey: seller.Public(), Addrs: []string{"/ip4/127.0.0.1/tcp/4100", "/ip4/127.0.0.1/udp/4100/quic-v1"}}
		id, err := peerID(remote.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		addrs, err := parseAddresses(remote.Addrs, false)
		if err != nil {
			t.Fatal(err)
		}
		backoff := h.transport.Network().(*swarm.Swarm).Backoff()
		start := time.Now()
		backoff.AddBackoff(id, addrs[0])
		if err := h.AwaitLeaseDial(t.Context(), remote, slot); err != nil || time.Since(start) != 0 {
			t.Fatal("one unblocked address should suffice", err)
		}
		backoff.AddBackoff(id, addrs[1])
		for _, bad := range []Contact{
			{PublicKey: h.Contact().PublicKey, Addrs: remote.Addrs},
			{PublicKey: remote.PublicKey, Addrs: []string{tcpAddr}},
			{PublicKey: remote.PublicKey, Addrs: []string{remote.Addrs[0], remote.Addrs[0]}},
		} {
			if err := h.AwaitLeaseDial(t.Context(), bad, slot); err != ErrDenied || time.Since(start) != 0 {
				t.Fatal("unapproved address entered wait", err)
			}
		}
		bad := bytes.Clone(proposal)
		bad[len(bad)-1] ^= 1
		if receipt, err := h.RequestLease(t.Context(), remote, slot, bad); receipt != nil || err != ErrDenied || time.Since(start) != 0 {
			t.Fatal("unauthenticated proposal entered wait", err)
		}
		for range cap(h.calls) {
			h.calls <- struct{}{}
		}
		if err := h.AwaitLeaseDial(t.Context(), remote, slot); err != ErrBusy || time.Since(start) != 0 {
			t.Fatal("wait bypassed the call limit", err)
		}
		for range cap(h.calls) {
			<-h.calls
		}
		ctx, cancel := context.WithTimeout(t.Context(), 125*time.Millisecond)
		defer cancel()
		if err := h.AwaitLeaseDial(ctx, remote, slot); err != context.DeadlineExceeded || time.Since(start) != 125*time.Millisecond || len(h.calls) != 0 {
			t.Fatal("caller deadline failed", err)
		}
		interrupted, interrupt := context.WithCancel(t.Context())
		defer interrupt()
		time.AfterFunc(50*time.Millisecond, interrupt)
		if err := h.AwaitLeaseDial(interrupted, remote, slot); err != context.Canceled || time.Since(start) != 175*time.Millisecond || len(h.calls) != 0 {
			t.Fatal("caller cancellation failed", err)
		}
		if err := h.awaitLeaseDial(t.Context(), remote, start.Add(250*time.Millisecond).UnixMilli()); err != ErrDenied || time.Since(start) != 250*time.Millisecond {
			t.Fatal("wait outlived lease", err)
		}
		if !backoff.Backoff(id, addrs[0]) || !backoff.Backoff(id, addrs[1]) {
			t.Fatal("wait cleared address penalties")
		}
		if err := h.AwaitLeaseDial(t.Context(), remote, slot); err != nil || time.Since(start) != swarm.BackoffBase {
			t.Fatal("did not wait for the first cooldown", err, time.Since(start))
		}
		for _, addr := range addrs {
			backoff.AddBackoff(id, addr)
		}
		start = time.Now()
		if err := h.AwaitLeaseDial(t.Context(), remote, slot); !errors.Is(err, ErrProbe) || time.Since(start) != 5500*time.Millisecond || len(h.calls) != 0 {
			t.Fatal("longer cooldown exceeded the dispatch budget", err, time.Since(start))
		}
		start = time.Now()
		time.AfterFunc(100*time.Millisecond, stop)
		if err := h.AwaitLeaseDial(t.Context(), remote, slot); err != ErrDisabled || time.Since(start) != 100*time.Millisecond || len(h.calls) != 0 {
			t.Fatal("host shutdown did not cancel wait", err)
		}
	})
}

// This transport fixture can only replay one already signed receipt.
// Durable reservation and restoration are exercised in provider/leases.
type leaseReplayAdmission struct {
	seller            *peer.Identity
	slot              peer.LeaseSlot
	proposal, receipt []byte
	calls             atomic.Int32
}

func (a *leaseReplayAdmission) Matches(network string, id *peer.Identity, ad *provider.Advertiser) bool {
	return network == a.slot.Network && id == a.seller && ad.Matches(network, id)
}

func (a *leaseReplayAdmission) Reserve(ctx context.Context, requester ed25519.PublicKey, raw []byte) ([]byte, error) {
	a.calls.Add(1)
	if ctx.Err() != nil || !bytes.Equal(requester, a.slot.Requester[:]) || !bytes.Equal(raw, a.proposal) {
		return nil, ErrDenied
	}
	return bytes.Clone(a.receipt), nil
}

func TestRequestLeaseAfterFailedDial(t *testing.T) {
	ctx := t.Context()
	seller := identity(t)
	client, slot, proposal := leaseBackoffClient(t, ctx, seller)
	receipt, err := seller.AcceptLease(slot, proposal, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	original := start(t, seller, slot.Network, client.identity, tcpAddr)
	remote := original.Contact()
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	if got, err := client.RequestLease(ctx, remote, slot, proposal); got != nil || !errors.Is(err, ErrProbe) {
		t.Fatal("expected a single failed dial", err)
	}
	id, err := peerID(remote.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := parseAddresses(remote.Addrs, false)
	if err != nil || !client.transport.Network().(*swarm.Swarm).Backoff().Backoff(id, addrs[0]) {
		t.Fatal("failed dial did not trigger a cooldown", err)
	}
	admission := &leaseReplayAdmission{seller: seller, slot: slot, proposal: proposal, receipt: receipt}
	var ready atomic.Bool
	ready.Store(true)
	restarted, err := Start(ctx, seller, Config{
		Enabled: true, Network: slot.Network, Listen: remote.Addrs, Invited: []ed25519.PublicKey{client.contact.PublicKey},
		Advertiser: offerFixture(t, seller, provider.ProviderOnly, &ready), Leases: admission,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if err := client.AwaitLeaseDial(ctx, remote, slot); err != nil || admission.calls.Load() != 0 {
		t.Fatal("preflight could not wait without dispatch", err)
	}
	got, err := client.RequestLease(ctx, remote, slot, proposal)
	if err != nil || !bytes.Equal(got, receipt) || admission.calls.Load() != 1 || time.Since(begin) < swarm.BackoffBase {
		t.Fatal("explicit recovery did not dispatch exactly once after cooldown", err, admission.calls.Load(), time.Since(begin))
	}
}
