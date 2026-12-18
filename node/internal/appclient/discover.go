//go:build darwin || linux

package appclient

import (
	"bytes"
	"context"
	"math"
	"slices"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

// Discover requires the current local peer, release and activation pins.
// Only explicit seeds are contacted. Query independently checks authority
// and the listener commitments again before sending any application data.
func Discover(ctx context.Context, h *p2p.Host, db *storage.Store, plan manifest.Plan, pin release.Pin, expected [32]byte, seeds []p2p.Contact) (routing.Grant, []p2p.Contact, error) {
	return discover(ctx, h, db, plan, pin, expected, seeds, discoveryOptions{})
}

// DiscoverWithSkew also accepts a standby schedule. The local operator
// supplies the clock uncertainty independently of every directory peer.
func DiscoverWithSkew(ctx context.Context, h *p2p.Host, db *storage.Store, plan manifest.Plan, pin release.Pin, expected [32]byte, seeds []p2p.Contact, skew time.Duration) (routing.Grant, []p2p.Contact, error) {
	return discover(ctx, h, db, plan, pin, expected, seeds, discoveryOptions{scheduled: true, skew: skew})
}

func discover(ctx context.Context, h *p2p.Host, db *storage.Store, plan manifest.Plan, pin release.Pin, expected [32]byte, seeds []p2p.Contact, options discoveryOptions) (routing.Grant, []p2p.Contact, error) {
	if err := ctx.Err(); err != nil {
		return routing.Grant{}, nil, err
	}
	if db == nil {
		return routing.Grant{}, nil, routing.ErrInvalid
	}
	_, g, contacts, err := fetch(ctx, h, db, plan, pin, expected, seeds, options)
	return g, contacts, err
}

// FetchPinned verifies candidate records before a first local enrollment.
// All pins must come from a trusted source separate from the seeds. It
// cannot enroll a peer, change a checkpoint or authorize a query.
func FetchPinned(ctx context.Context, h *p2p.Host, plan manifest.Plan, pin release.Pin, expected [32]byte, seeds []p2p.Contact) (release.Verified, routing.Grant, []p2p.Contact, error) {
	return fetch(ctx, h, nil, plan, pin, expected, seeds, discoveryOptions{})
}

// FetchPinnedWithSkew verifies a public candidate before enrollment,
// including standby schedules. This lookup never writes a local checkpoint.
func FetchPinnedWithSkew(ctx context.Context, h *p2p.Host, plan manifest.Plan, pin release.Pin, expected [32]byte, seeds []p2p.Contact, skew time.Duration) (release.Verified, routing.Grant, []p2p.Contact, error) {
	return fetch(ctx, h, nil, plan, pin, expected, seeds, discoveryOptions{scheduled: true, skew: skew})
}

type discoveryOptions struct {
	scheduled bool
	skew      time.Duration
	// A paired application reader already knows the approved schedule.
	// A cold bootstrapper has only a pin until it sees a signed listing.
	current *routing.Grant
	guard   *readerGuard
	read    *routing.ReadObservation
}

func (o discoveryOptions) validSeeds(n int) bool {
	return n > 0 && (n <= 3 || o.scheduled && n == 4) && o.skew >= 0 && o.skew <= 24*time.Hour
}

func (o discoveryOptions) recover(ctx context.Context, v release.Verified, expected [32]byte, approval []byte) (routing.Grant, error) {
	if o.scheduled {
		return routing.RecoverWithSkew(ctx, v, expected, approval, time.Now(), o.skew)
	}
	return routing.Recover(ctx, v, expected, approval, time.Now())
}

func fetch(parent context.Context, h *p2p.Host, db checkpoint, plan manifest.Plan, pin release.Pin, expected [32]byte, seeds []p2p.Contact, options discoveryOptions) (release.Verified, routing.Grant, []p2p.Contact, error) {
	fail := func(err error) (release.Verified, routing.Grant, []p2p.Contact, error) {
		return release.Verified{}, routing.Grant{}, nil, err
	}
	if err := parent.Err(); err != nil {
		return fail(err)
	}
	if h == nil || !options.validSeeds(len(seeds)) || !plan.PaperProfile() ||
		pin.Network != "research" || plan.Network.Alias != pin.Network || !records.ValidIssuer(pin.Owner[:]) ||
		pin.Agent == [32]byte{} || pin.Generation == 0 || pin.Generation > math.MaxInt64 ||
		pin.Digest == [32]byte{} || expected == [32]byte{} || expected == pin.Digest {
		return fail(routing.ErrInvalid)
	}
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	check := func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !h.Stats().Enabled {
			return p2p.ErrDisabled
		}
		if h.NetworkID() != pin.Network {
			return routing.ErrInvalid
		}
		if db != nil {
			if err := db.CheckActivation(ctx, pin, expected); err != nil {
				return err
			}
			local, err := db.PeerPin(ctx)
			if err != nil {
				return err
			}
			if len(local) != 32 || !bytes.Equal(local, h.Contact().PublicKey) {
				return routing.ErrInvalid
			}
		}
		if options.current != nil {
			if _, ok := options.guard.observe(*options.current); !ok {
				return routing.ErrInvalid
			}
		}
		return ctx.Err()
	}
	lookup := h.LookupPaperChecked
	if options.scheduled {
		lookup = h.LookupScheduledPaperChecked
	}
	key := p2p.PaperKey{Agent: pin.Agent, Release: pin.Digest, Activation: expected, Generation: pin.Generation}
	if options.current != nil {
		seeds = standbyLast(*options.current, options.guard, seeds)
	}
	seen := make(map[[32]byte]bool, len(seeds))
	for i, seed := range seeds {
		if p2p.ValidateContact(seed) != nil || seen[[32]byte(seed.PublicKey)] {
			continue
		}
		seen[[32]byte(seed.PublicKey)] = true
		seed = cloneContact(seed)
		if err := check(ctx); err != nil {
			return fail(err)
		}
		authorize := check
		budget := attemptBudget(ctx, len(seeds)-i, 3*time.Second)
		var member routing.Member
		if known := options.current; known != nil {
			var found bool
			member, found = memberForContact(*known, seed)
			now, ok := options.guard.observe(*known)
			if !ok {
				return fail(routing.ErrInvalid)
			}
			if !found || !options.guard.permits(now, *known, member) {
				continue
			}
			budget = min(budget, time.Until(now.deadline(member.Slot.EndsMS, known.Uncertainty())))
			authorize = func(write context.Context) error {
				if err := check(write); err != nil {
					return err
				}
				return options.guard.check(*known, member)
			}
		}
		attempt, stop := context.WithTimeout(ctx, budget)
		if attempt.Err() != nil {
			stop()
			continue
		}
		var ordinal uint32
		if options.read != nil && options.current != nil {
			ordinal = memberOrdinal(*options.current, member)
			options.read.Lookups |= 1 << (ordinal - 1)
		}
		listing, err := lookup(attempt, seed, key, authorize)
		end, _ := attempt.Deadline()
		late := attempt.Err() != nil || !time.Now().Before(end)
		stop()
		if err != nil || late {
			continue
		}
		v, err := release.Verify(ctx, plan, pin, listing.Release, time.Now())
		if err != nil {
			continue
		}
		grant, err := options.recover(ctx, v, expected, listing.Activation)
		if err != nil {
			continue
		}
		members := grant.Members()
		contacts, err := approvedContacts(pin.Network, members, seed, listing.Contacts)
		if err != nil {
			continue
		}
		if err := check(ctx); err != nil {
			return fail(err)
		}
		// A and D may both be ineligible during handover. The signed
		// schedule still identifies B and C for public reads.
		now, ok := options.guard.observe(grant)
		if !ok {
			return fail(routing.ErrInvalid)
		}
		if options.current != nil && !options.guard.permits(now, grant, member) {
			continue
		}
		if options.read != nil {
			options.read.Directory = ordinal
		}
		return v, grant, contacts, nil
	}
	if err := check(ctx); err != nil {
		return fail(err)
	}
	return fail(ErrUnavailable)
}

func cloneContact(c p2p.Contact) p2p.Contact {
	return p2p.Contact{PublicKey: bytes.Clone(c.PublicKey), Addrs: slices.Clone(c.Addrs)}
}

// Check every contact in signed slot order before preferring the responding
// seed. Its complete listener set must match, even if a subset was reachable.
func approvedContacts(network string, members []routing.Member, seed p2p.Contact, contacts []p2p.Contact) ([]p2p.Contact, error) {
	if len(contacts) != len(members) || len(members) != 3 && len(members) != 4 {
		return nil, routing.ErrInvalid
	}
	responder, err := p2p.ReadinessEndpoint(network, seed)
	if err != nil {
		return nil, routing.ErrInvalid
	}
	first := -1
	result := make([]p2p.Contact, len(members))
	for i, m := range members {
		c := contacts[i]
		endpoint, err := p2p.ReadinessEndpoint(network, c)
		if err != nil || endpoint != m.Endpoint || !bytes.Equal(c.PublicKey, m.Slot.Provider[:]) {
			return nil, routing.ErrInvalid
		}
		if endpoint == responder && bytes.Equal(c.PublicKey, seed.PublicKey) {
			first = i
		}
		result[i] = cloneContact(c)
	}
	if first < 0 {
		return nil, routing.ErrInvalid
	}
	preferred := result[first]
	copy(result[1:first+1], result[:first])
	result[0] = preferred
	return result, nil
}
