package policy

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"regexp"
	"sync"

	"bunker.local/node/internal/records"
)

const (
	MaxBindings    = 64
	MaxDelegations = 4
	allPhases      = Plan | Admission | Invocation | Dispatch
)

var (
	ErrDenied   = errors.New("operation outside signed policy")
	ErrStale    = errors.New("authority head is stale or unavailable")
	bindingName = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
)

// ValidBinding reports whether a name can identify a tool in a WASM grant.
func ValidBinding(name string) bool { return bindingName.MatchString(name) }

type view struct {
	anchor     Anchor
	envelope   Digest
	start, end int64
	bindings   map[string]Binding
}

// The signed view is immutable. Checks perform cryptography outside the lock
// and recheck head and time before returning. A successful preview never
// reserves capacity, records an intent or grants a future dispatch.
type Evaluator struct {
	// Serialize only the final local durable commit with head rotation.
	// No network, guest or dispatch runs inside this critical section.
	rotation sync.RWMutex
	mu       sync.Mutex
	clock    Clock
	current  *view
	last     int64
}

func New(anchor Anchor, initial Head, signature []byte, clock Clock) (*Evaluator, error) {
	if clock == nil {
		return nil, ErrDenied
	}
	v, err := verifyHead(anchor, initial, signature)
	if err != nil {
		return nil, err
	}
	now := clock.Now().Unix()
	if now < v.start || now >= v.end {
		return nil, ErrStale
	}
	return &Evaluator{clock: clock, current: v, last: now}, nil
}

func verifyHead(anchor Anchor, h Head, signature []byte) (*view, error) {
	if anchor.Generation == 0 || anchor.Head == (Digest{}) || !records.ValidNetwork(anchor.Network) ||
		!records.ValidIssuer(anchor.Owner[:]) || !records.ValidIssuer(anchor.Audience[:]) || anchor.Owner == anchor.Audience ||
		h.Network != anchor.Network || h.Audience != anchor.Audience || h.Generation != anchor.Generation ||
		(h.Generation == 1) != (h.Previous == (Digest{})) || h.NotBefore <= 0 || h.Expires <= h.NotBefore ||
		len(h.Bindings) == 0 || len(h.Bindings) > MaxBindings {
		return nil, ErrDenied
	}
	bindings := make(map[string]Binding, len(h.Bindings))
	for _, b := range h.Bindings {
		if !validBinding(b) {
			return nil, ErrDenied
		}
		if _, ok := bindings[b.Scope.Binding]; ok {
			return nil, ErrDenied
		}
		bindings[b.Scope.Binding] = b
	}
	raw, err := h.Payload()
	if err != nil || sha256.Sum256(raw) != anchor.Head || records.Verify(signature, anchor.Owner[:], raw) != nil {
		return nil, ErrDenied
	}
	return &view{anchor: anchor, envelope: sha256.Sum256(signature), start: h.NotBefore, end: h.Expires, bindings: bindings}, nil
}

// Anchor returns the current public pin for independent checkpointing.
// Trusted storage must protect the checkpoint against rollback on restart.
func (e *Evaluator) Anchor() Anchor {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.current == nil {
		return Anchor{}
	}
	return e.current.anchor
}

// Advance revokes every outstanding grant, even when scope is unchanged.
// A missing or invalid signed successor cannot alter the installed head.
func (e *Evaluator) Advance(ctx context.Context, next Head, signature []byte) error {
	return e.advance(ctx, next, signature, nil)
}

func (e *Evaluator) advance(ctx context.Context, next Head, signature []byte, commit *buildAdvance) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	anchor := e.Anchor()
	if anchor.Generation == 0 || anchor.Generation == math.MaxUint64 || next.Generation != anchor.Generation+1 || next.Previous != anchor.Head {
		return ErrStale
	}
	raw, err := next.Payload()
	if err != nil {
		return ErrDenied
	}
	nextAnchor := anchor
	nextAnchor.Generation++
	nextAnchor.Head = sha256.Sum256(raw)
	v, err := verifyHead(nextAnchor, next, signature)
	if err != nil {
		return err
	}
	e.rotation.Lock()
	defer e.rotation.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.current.anchor != anchor {
		return ErrStale
	}
	now := e.clock.Now().Unix()
	if now < e.last || now < v.start || now >= v.end {
		return ErrStale
	}
	if commit != nil {
		if e.current.envelope != commit.previous {
			return ErrStale
		}
		if err := commit.tx.Commit(); err != nil {
			return err
		}
	}
	e.last = now
	e.current = v
	return nil
}

func validBinding(b Binding) bool {
	s := b.Scope
	if !bindingName.MatchString(s.Binding) || s.Resource == (Digest{}) || s.Destination == (Digest{}) ||
		s.Operation < Build || s.Operation > Workflow || b.Phases == 0 || b.Phases & ^allPhases != 0 || b.MaxDepth > MaxDelegations {
		return false
	}
	// A workflow is a separate, local authority with no delegation. Ordinary
	// owner transitions cannot select these adapters or authorize dispatch.
	if s.Operation == Workflow {
		return (s.Binding == "model-complete" || s.Binding == "email-send" || s.Binding == "repository-read") &&
			s.Class == OwnerPrivate && b.MaxDepth == 0 && b.Phases == allPhases &&
			b.Maximum.InputBytes > 0 && b.Maximum.ReplyBytes > 0 && b.Maximum.WallMS > 0 &&
			within(b.Maximum, Limits{InputBytes: 16384, ReplyBytes: 16384, WallMS: 5000})
	}
	if s.Class == OwnerPrivate {
		if s.Binding != "owner-inbox" || s.Operation != Transition || b.Phases != Invocation || b.MaxDepth != 0 {
			return false
		}
	} else if s.Class != Public || s.Binding == "owner-inbox" {
		return false
	}
	// Neither reads nor state transitions confer dispatch authority.
	if (s.Operation == Query || s.Operation == Transition) && b.Phases&Dispatch != 0 {
		return false
	}
	return within(b.Maximum, Limits{InputBytes: 262144, ReplyBytes: 1 << 20, WasmMemoryBytes: 64 << 20, Fuel: 1_000_000_000, WallMS: 30000})
}
func within(n, max Limits) bool {
	return n.InputBytes <= max.InputBytes && n.ReplyBytes <= max.ReplyBytes && n.WasmMemoryBytes <= max.WasmMemoryBytes &&
		n.Fuel <= max.Fuel && n.WallMS <= max.WallMS && n.AmountMicrounits <= max.AmountMicrounits
}

func (e *Evaluator) viewAt(ctx context.Context, expected *view) (*view, int64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	v := e.current
	if v == nil || (expected != nil && expected != v) {
		return nil, 0, ErrStale
	}
	now := e.clock.Now().Unix()
	if now < e.last {
		return nil, 0, ErrStale
	}
	e.last = now
	if now < v.start || now >= v.end {
		return nil, 0, ErrStale
	}
	return v, now, nil
}

func (e *Evaluator) Check(ctx context.Context, r Request, chain []SignedGrant) error {
	v, now, err := e.viewAt(ctx, nil)
	if err != nil {
		return err
	}
	if err := v.checkChainAt(ctx, r, chain, now); err != nil {
		return err
	}
	_, now, err = e.viewAt(ctx, v)
	if err != nil {
		return err
	}
	// Each verified child interval is contained within its parent's.
	leaf := chain[len(chain)-1].Grant
	if now < leaf.NotBefore || now >= leaf.Expires || (r.InboxExpires != 0 && now >= r.InboxExpires) ||
		(r.WorkflowExpires != 0 && now >= r.WorkflowExpires) {
		return ErrStale
	}
	return nil
}

// checkChainAt checks a signed chain against one immutable policy snapshot.
// Only Check can establish live authority and recheck time after validation.
func (v *view) checkChainAt(ctx context.Context, r Request, chain []SignedGrant, now int64) error {
	a := v.anchor
	if r.Generation != a.Generation {
		return ErrStale
	}
	if r.Network != a.Network || r.Audience != a.Audience || len(chain) == 0 || len(chain) > MaxDelegations+1 ||
		r.Phase == 0 || r.Phase&(r.Phase-1) != 0 {
		return ErrDenied
	}
	if r.Scope.Operation == Workflow {
		if r.InboxExpires != 0 || r.WorkflowExpires <= now || len(chain) != 1 {
			return ErrDenied
		}
	} else if r.WorkflowExpires != 0 {
		return ErrDenied
	} else if r.Scope.Class == OwnerPrivate {
		if r.InboxExpires <= 0 || now >= r.InboxExpires {
			return ErrStale
		}
	} else if r.InboxExpires != 0 {
		return ErrDenied
	}
	bound, ok := v.bindings[r.Scope.Binding]
	if !ok || r.Scope != bound.Scope || r.Phase&bound.Phases == 0 {
		return ErrDenied
	}
	var parent Digest
	issuer := a.Owner
	start, end := v.start, v.end
	seen := map[Digest]bool{}
	issued := map[Key]bool{issuer: true}
	for i, signed := range chain {
		if err := ctx.Err(); err != nil {
			return err
		}
		g := signed.Grant
		permit := g.Permission
		if r.Scope.Operation == Workflow && (!validBinding(permit) || r.WorkflowExpires > g.Expires) {
			return ErrDenied
		}
		if g.Generation != a.Generation || g.Head != a.Head {
			return ErrStale
		}
		if g.Network != a.Network || g.Audience != a.Audience || g.Parent != parent || g.Issuer != issuer ||
			g.ID == (Digest{}) || seen[g.ID] || issued[g.Subject] || !records.ValidIssuer(g.Subject[:]) {
			return ErrDenied
		}
		if g.NotBefore < start || g.Expires > end || g.NotBefore >= g.Expires || now < g.NotBefore || now >= g.Expires {
			return ErrStale
		}
		if permit.Scope != bound.Scope || permit.Phases & ^bound.Phases != 0 || permit.Phases&r.Phase == 0 ||
			!within(permit.Maximum, bound.Maximum) || permit.MaxDepth > bound.MaxDepth || (i > 0 && permit.MaxDepth == bound.MaxDepth) {
			return ErrDenied
		}
		payload, err := g.Payload()
		if err != nil || records.Verify(signed.Signature, issuer[:], payload) != nil {
			return ErrDenied
		}
		parent = sha256.Sum256(payload)
		issuer = g.Subject
		seen[g.ID] = true
		issued[issuer] = true
		start, end = g.NotBefore, g.Expires
		bound = permit
	}
	if r.Principal != issuer || !within(r.Usage, bound.Maximum) {
		return ErrDenied
	}
	return nil
}
