//go:build darwin || linux

package routing_test

import (
	"crypto/sha256"
	"errors"
	"math"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/routing"
)

// Independently sign a provider offer, requester proposal and provider
// receipt, including a second proposal that a durable provider must refuse.
func watcherClaim(t *testing.T, slot peer.LeaseSlot, provider, nonce byte, at int64) routing.LeaseClaim {
	t.Helper()
	o := peer.ResourceOffer{
		Network: slot.Network, Provider: slot.Provider, Requester: slot.Requester, Nonce: [32]byte{nonce},
		IssuedMS: at - 1, ExpiresMS: at + 100,
		Capacity:  peer.OfferCapacity{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: slot.StorageBytes, TrafficBytesPerSecond: slot.TrafficBytesPerSecond},
		Terms:     peer.OfferTerms{Limits: slot.Limits, WorkerMemoryBytes: slot.WorkerMemoryBytes, RetentionSeconds: 60},
		Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
	}
	offer := seal(t, provider, canonical(t, map[int]any{1: "bunker/provider-offer", 2: 1, 3: o}))
	proposal := seal(t, 2, canonical(t, peer.LeaseRequest{
		Domain: "bunker/lease-request", Major: 1, Slot: slot, OfferHash: sha256.Sum256(offer), Offer: offer, Nonce: o.Nonce,
	}))
	receipt := seal(t, provider, canonical(t, peer.LeaseReceipt{
		Domain: "bunker/lease-acceptance", Major: 1, Network: slot.Network, Provider: slot.Provider,
		Requester: slot.Requester, ID: slot.ID, ProposalHash: sha256.Sum256(proposal), AcceptedMS: at,
	}))
	return routing.LeaseClaim{Proposal: proposal, Receipt: receipt}
}

func TestVerifyConflict(t *testing.T) {
	v, s := fixture(t, plan(t), component)
	s.IssuedMS = launchMS
	slot := s.Members[1].Slot
	a := watcherClaim(t, slot, 3, 10, acceptMS)
	b := watcherClaim(t, slot, 3, 11, launchMS+1)
	s.Members[1].Receipt = sha256.Sum256(a.Receipt)
	g := grant(t, v, s)
	now := time.UnixMilli(launchMS + 2)
	pair := routing.Conflict{a, b}
	raw := canonical(t, pair)
	decoded, err := records.DecodeUnsigned[routing.Conflict](raw)
	must(t, err)
	must(t, g.VerifyConflict(2, decoded, now))
	must(t, g.VerifyConflict(2, routing.Conflict{b, a}, now))

	ack, err := records.OpenTyped[peer.LeaseReceipt](a.Receipt, slot.Provider[:])
	must(t, err)
	ack.AcceptedMS++
	retry := routing.LeaseClaim{Proposal: a.Proposal, Receipt: seal(t, 3, canonical(t, ack))}
	other := slot
	other.Job = "other-job"
	for name, invalid := range map[string]routing.Conflict{
		"repeat":                       {a, a},
		"same proposal accepted twice": {a, retry},
		"uncommitted pair":             {b, watcherClaim(t, slot, 3, 12, acceptMS)},
		"wrong job":                    {a, watcherClaim(t, other, 3, 13, acceptMS)},
		"wrong signer":                 {a, watcherClaim(t, slot, 4, 14, acceptMS)},
		"future acceptance":            {a, watcherClaim(t, slot, 3, 15, launchMS+3)},
		"mixed pair":                   {a, {Proposal: b.Proposal, Receipt: a.Receipt}},
		"missing":                      {a, {}},
		"oversize":                     {a, {Proposal: make([]byte, peer.MaxProposalBytes+1), Receipt: b.Receipt}},
	} {
		if !errors.Is(g.VerifyConflict(2, invalid, now), routing.ErrInvalid) {
			t.Fatal("accepted", name)
		}
	}
	for _, ordinal := range []uint32{0, 1, 3, 4, math.MaxUint32} {
		if g.VerifyConflict(ordinal, pair, now) == nil {
			t.Fatal("accepted ordinal", ordinal)
		}
	}
	if (routing.Grant{}).VerifyConflict(2, pair, now) == nil ||
		g.VerifyConflict(2, pair, time.UnixMilli(s.IssuedMS-1)) == nil ||
		g.VerifyConflict(2, pair, time.UnixMilli(s.ExpiresMS)) == nil {
		t.Fatal("accepted without a live grant")
	}
	s.Members[1].Receipt = sha256.Sum256(b.Receipt)
	if grant(t, v, s).VerifyConflict(2, pair, now) == nil {
		t.Fatal("accepted launch receipt issued after activation")
	}
}

func TestVerifyConflictHandover(t *testing.T) {
	v, s, _ := handoverFixture(t)
	s.IssuedMS = launchMS
	slot := s.Members[3].Slot
	pair := routing.Conflict{watcherClaim(t, slot, 5, 1, acceptMS), watcherClaim(t, slot, 5, 2, cutMS+1)}
	s.Members[3].Receipt = sha256.Sum256(pair[0].Receipt)
	digest, signed := handoverApproval(t, s)
	skew := 250 * time.Millisecond
	cut := time.UnixMilli(cutMS)
	g, err := routing.RecoverWithSkew(t.Context(), v, digest, signed, cut, skew)
	must(t, err)
	if g.VerifyConflict(4, pair, cut.Add(-skew)) == nil || g.VerifyConflict(4, pair, cut.Add(skew)) == nil {
		t.Fatal("accepted before standby eligibility or inside clock uncertainty")
	}
	must(t, g.VerifyConflict(4, pair, cut.Add(skew+time.Millisecond)))
}
