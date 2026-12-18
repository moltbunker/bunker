//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"slices"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/routing"
)

func (s *Serving) MatchesDirectory(network string, id *peer.Identity) bool {
	return s.MatchesPaper(network, id)
}

func cloneListing(src p2p.PaperListing) p2p.PaperListing {
	out := p2p.PaperListing{Release: bytes.Clone(src.Release), Activation: bytes.Clone(src.Activation), Contacts: make([]p2p.Contact, len(src.Contacts))}
	for i, c := range src.Contacts {
		out.Contacts[i] = p2p.Contact{PublicKey: bytes.Clone(c.PublicKey), Addrs: slices.Clone(c.Addrs)}
	}
	return out
}

// PublishListing is an explicit local decision to disclose these public
// records and all signed listener sets to invited readers. It never dials a
// contact or grants access to the management plane or activation evidence.
func (s *Serving) PublishListing(ctx context.Context, listing p2p.PaperListing) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || len(listing.Contacts) != 3 && len(listing.Contacts) != 4 {
		return ErrDenied
	}
	a := s.current.Load()
	if a == nil || a.requester != nil && !bytes.Equal(listing.Activation, a.requester.approval) {
		return ErrDenied
	}
	v := a.transfer.release
	if err := v.CheckApproval(listing.Release); err != nil {
		return err
	}
	g, err := routing.RecoverWithSkew(ctx, v, a.grant.Digest(), listing.Activation, s.manager.config.Now(), a.grant.Uncertainty())
	if err != nil || g.Release() != a.grant.Release() || g.Digest() != a.grant.Digest() ||
		g.Uncertainty() != a.grant.Uncertainty() {
		return ErrDenied
	}
	members := g.Members()
	if len(members) != len(listing.Contacts) {
		return ErrDenied
	}
	for i, m := range members {
		contact := listing.Contacts[i]
		endpoint, err := p2p.ReadinessEndpoint(s.slot.Network, contact)
		if err != nil || endpoint != m.Endpoint || !bytes.Equal(contact.PublicKey, m.Slot.Provider[:]) {
			return ErrDenied
		}
	}
	if err := a.check(ctx, 0); err != nil {
		return err
	}
	// Every permitted retry has the same signed commitments. Nothing about
	// subsequent caller-owned slice mutations can affect the served copy.
	snapshot := cloneListing(listing)
	a.directory.CompareAndSwap(nil, &snapshot)
	return nil
}

// Limit expensive lease and storage checks independently of the transport
// stream cap, including for a peer sending valid public requests in a loop.
func (a *activePaper) allowLookup() bool {
	a.limits.Lock()
	defer a.limits.Unlock()
	now := time.Now()
	if a.window.IsZero() || now.Sub(a.window) >= time.Second {
		a.window = now
		a.lookups = 0
	}
	if a.lookups >= 8 {
		return false
	}
	a.lookups++
	return true
}

func (s *Serving) LookupPaper(parent context.Context, requester []byte, key p2p.PaperKey) (p2p.PaperListing, error) {
	var empty p2p.PaperListing
	if err := parent.Err(); err != nil {
		return empty, err
	}
	if s == nil || key.Agent != s.slot.Agent || key.Release != s.slot.Release || key.Generation != s.slot.Generation || !records.ValidIssuer(requester) {
		return empty, ErrDenied
	}
	a := s.current.Load()
	if a == nil || key.Activation != a.grant.Digest() {
		return empty, ErrDenied
	}
	listing := a.directory.Load()
	if listing == nil || !a.allowLookup() {
		return empty, ErrDenied
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	stop := context.AfterFunc(s.manager.life, cancel)
	defer stop()
	charge := uint64(p2p.MaxListingExchange)
	if len(listing.Contacts) == 4 {
		charge = p2p.MaxStandbyListingExchange
	}
	if err := a.check(ctx, charge); err != nil {
		return empty, err
	}
	t := a.transfer
	if _, err := t.store.Read(ctx, t.release.Component(), t.release.Size()); err != nil {
		return empty, err
	}
	out := cloneListing(*listing)
	if err := a.check(ctx, 0); err != nil {
		return empty, err
	}
	return out, nil
}
