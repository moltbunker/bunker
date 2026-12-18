//go:build darwin || linux

package appclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"sync"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/storage"
)

// Keep the shared network path independent of enrollment authority.
type checkpoint interface {
	PeerPin(context.Context) (ed25519.PublicKey, error)
	CheckActivation(context.Context, release.Pin, [32]byte) error
}

type readOnly struct {
	store    *storage.Store
	rejoin   *storage.RejoinPin
	approval []byte
}

func (r readOnly) PeerPin(ctx context.Context) (ed25519.PublicKey, error) {
	return r.store.PeerPin(ctx)
}
func (r readOnly) CheckActivation(ctx context.Context, p release.Pin, a [32]byte) error {
	if r.rejoin != nil {
		if r.rejoin.Release.Pin() != p || r.rejoin.Activation != a {
			return routing.ErrInvalid
		}
		signed, err := r.store.RejoinHandover(ctx, *r.rejoin)
		if err != nil {
			return err
		}
		if !bytes.Equal(signed, r.approval) {
			return routing.ErrInvalid
		}
	}
	return r.store.CheckReader(ctx, p, a)
}

// Reader is one application selected at daemon startup. The RPC caller
// cannot change the pins, choose a peer or supply its own signed records.
type Reader struct {
	host  *p2p.Host
	trust readOnly
	plan  manifest.Plan
	grant routing.Grant
	seeds []p2p.Contact
	slots chan struct{}
	guard *readerGuard

	mu     sync.Mutex
	status routing.ReaderStatus
	probes [4]probeWindow
}

// OpenReader is a trusted local configuration operation. All six pins must
// come from the operator, independently of the records. No dial is possible
// until both signatures and every configured listener set have been checked.
func OpenReader(ctx context.Context, h *p2p.Host, db *storage.Store, cfg ReaderConfig) (*Reader, error) {
	return openReader(ctx, h, db, cfg, discoveryOptions{})
}

// OpenReaderWithSkew requires a signed v2 standby schedule and a positive
// local clock error bound. Every seed still needs a local invitation.
func OpenReaderWithSkew(ctx context.Context, h *p2p.Host, db *storage.Store, cfg ReaderConfig, skew time.Duration) (*Reader, error) {
	return openReader(ctx, h, db, cfg, discoveryOptions{scheduled: true, skew: skew})
}

func openReader(ctx context.Context, h *p2p.Host, db *storage.Store, cfg ReaderConfig, options discoveryOptions) (*Reader, error) {
	pin, expected, seeds := cfg.Pin, cfg.Activation, cfg.Seeds
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	guard := &readerGuard{last: time.Now()}
	if options.scheduled {
		if options.skew <= 0 || options.skew%time.Millisecond != 0 {
			return nil, routing.ErrInvalid
		}
		guard.anchor = guard.last
	}
	if h == nil || db == nil || !h.Stats().Enabled || pin.Network != "research" || pin.Network != h.NetworkID() || !options.validSeeds(len(seeds)) {
		return nil, routing.ErrInvalid
	}
	local, err := db.PeerPin(ctx)
	if err != nil {
		return nil, err
	}
	if len(local) != 32 || !bytes.Equal(local, h.Contact().PublicKey) {
		return nil, routing.ErrInvalid
	}
	frozen, err := cfg.Plan.Preview()
	if err != nil {
		return nil, routing.ErrInvalid
	}
	v, err := release.Verify(ctx, frozen.Plan, pin, cfg.ReleaseApproval, time.Now())
	if err != nil {
		return nil, err
	}
	trust := readOnly{store: db}
	if cfg.Rejoin != nil {
		p := *cfg.Rejoin
		if !options.scheduled || p.Skew != options.skew || p.Release.Pin() != v.Pin() ||
			p.Activation != expected || len(cfg.ActivationApproval) != 0 {
			return nil, routing.ErrInvalid
		}
		cfg.ActivationApproval, err = db.RejoinHandover(ctx, p)
		if err != nil {
			return nil, err
		}
		trust.rejoin, trust.approval = &p, cfg.ActivationApproval
	}
	g, err := options.recover(ctx, v, expected, cfg.ActivationApproval)
	if err != nil {
		return nil, err
	}
	r := &Reader{host: h, trust: trust, plan: frozen.Plan, grant: g, slots: make(chan struct{}, 4), guard: guard}
	seen := make(map[[32]byte]bool)
	members := g.Members()
	// RecoverWithSkew also supports fixed schedules for generic discovery.
	// A local reader must match its selected profile before enrollment.
	if options.scheduled != (len(members) == 4) {
		return nil, routing.ErrInvalid
	}
	if trust.rejoin != nil && (!bytes.Equal(local, members[0].Slot.Provider[:]) || r.guard.check(g, members[3]) != nil) {
		return nil, routing.ErrInvalid
	}
	for _, seed := range seeds {
		endpoint, err := p2p.ReadinessEndpoint(pin.Network, seed)
		if err != nil || !h.Invited(seed.PublicKey) || seen[endpoint] {
			return nil, routing.ErrInvalid
		}
		for i, m := range members {
			if endpoint == m.Endpoint && bytes.Equal(seed.PublicKey, m.Slot.Provider[:]) {
				seen[endpoint] = true
				r.seeds = append(r.seeds, cloneContact(seed))
				r.status.Seeds |= 1 << i
				break
			}
		}
		if !seen[endpoint] {
			return nil, routing.ErrInvalid
		}
	}
	if _, ok := r.guard.observe(g); len(members) < len(seeds) || !ok {
		return nil, routing.ErrInvalid
	}
	if cfg.Genesis != [32]byte{} || cfg.History != nil {
		history, check := release.VerifyHistory(ctx, frozen.Plan, v, cfg.Genesis, cfg.History, time.Now())
		if check != nil {
			return nil, check
		}
		if _, ok := r.guard.observe(g); !ok {
			return nil, routing.ErrInvalid
		}
		err = db.ImportReader(ctx, v, expected, history)
	} else {
		err = db.AuthorizeReader(ctx, v, expected)
	}
	if err != nil {
		return nil, err
	}
	if _, ok := r.guard.observe(g); !ok {
		return nil, routing.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	excluded, err := db.ReaderConflicts(ctx, g)
	if err != nil {
		return nil, err
	}
	guard.excluded.Store(excluded)
	if _, ok := guard.observe(g); !ok {
		return nil, routing.ErrInvalid
	}
	return r, nil
}

// Even an authenticated peer may never finish a response. Give each
// remaining attempt a share of the deadline. Early return frees the unused
// time for subsequent peers.
func attemptBudget(ctx context.Context, remaining int, limit time.Duration) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		return min(limit, time.Until(deadline)/time.Duration(remaining))
	}
	return limit
}

// Query does a fresh invited lookup on every call. Other invitations alone
// do not opt those peers into receiving the caller's public search terms.
func (r *Reader) Query(ctx context.Context, uri, route string, input []byte, activation [32]byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil || r.host == nil || activation != r.grant.Digest() || !paper.ValidInput(route, input) {
		return nil, routing.ErrInvalid
	}
	p := r.grant.Release()
	agent, digest, err := routing.ParsePinned(uri)
	if err != nil || agent != p.Agent || digest != p.Digest {
		return nil, routing.ErrInvalid
	}
	observed, ok := r.guard.observe(r.grant)
	if !ok {
		return nil, routing.ErrInvalid
	}
	if _, err := routing.Resolve(uri, r.grant, observed.wall); err != nil {
		return nil, err
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		return nil, paper.ErrBusy
	}
	ctx, cancel := context.WithDeadline(ctx, observed.deadline(r.grant.ExpiresMS(), r.grant.Uncertainty()))
	defer cancel()
	var read routing.ReadObservation
	reply, err := r.read(ctx, uri, route, input, &read)
	if err := r.complete(ctx, read, err); err != nil {
		return nil, err
	}
	return reply, nil
}

func (r *Reader) read(ctx context.Context, uri, route string, input []byte, read *routing.ReadObservation) ([]byte, error) {
	// Reserve at least two thirds of the available time for dispatch.
	lookup, stop := context.WithTimeout(ctx, attemptBudget(ctx, 3, 10*time.Second))
	options := discoveryOptions{
		scheduled: len(r.grant.Members()) == 4, skew: r.grant.Uncertainty(), current: &r.grant, guard: r.guard, read: read,
	}
	p, activation := r.grant.Release(), r.grant.Digest()
	seeds := r.preferred(r.seeds)
	if len(seeds) == 0 {
		stop()
		return nil, ErrUnavailable
	}
	_, g, hints, err := fetch(lookup, r.host, r.trust, r.plan, p, activation, seeds, options)
	stop()
	if err != nil {
		return nil, err
	}
	// A recovered owner signature can commit to fresh launch evidence for
	// this exact schedule. Both approvals have been verified independently.
	if g.Release() != p || g.Digest() != activation || g.Uncertainty() != r.grant.Uncertainty() {
		read.Directory = 0
		return nil, routing.ErrInvalid
	}
	targets := make([]p2p.Contact, 0, len(r.seeds))
	for _, hint := range hints {
		for _, seed := range r.seeds {
			if bytes.Equal(hint.PublicKey, seed.PublicKey) {
				targets = append(targets, seed)
				break
			}
		}
	}
	targets = r.preferred(targets)
	if len(targets) == 0 {
		return nil, ErrUnavailable
	}
	return query(ctx, r.host, r.trust, g, r.guard, targets, uri, route, input, read)
}
