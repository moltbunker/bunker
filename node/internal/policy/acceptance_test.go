package policy_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/testkit"
)

type fixture struct {
	clock                   *testkit.Clock
	owner, delegate, caller ed25519.PrivateKey
	head                    policy.Head
}

func identity(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("generate synthetic identity")
	}
	return key
}

func pub(key ed25519.PrivateKey) policy.Key {
	return policy.Key(key.Public().(ed25519.PublicKey))
}

func id() (d policy.Digest) {
	rand.Read(d[:])
	return d
}

func scenario(t testing.TB) fixture {
	t.Helper()
	const now = int64(1_800_000_000)
	b := policy.Binding{
		Scope:  policy.Scope{Binding: "paper-index", Operation: policy.Build, Class: policy.Public, Resource: id(), Destination: id()},
		Phases: policy.Plan | policy.Admission | policy.Invocation | policy.Dispatch, MaxDepth: 2,
		Maximum: policy.Limits{InputBytes: 4096, ReplyBytes: 2048, WasmMemoryBytes: 64 << 20, Fuel: 10_000_000, WallMS: 1000},
	}
	return fixture{
		clock: testkit.NewClock(time.Unix(now, 0)), owner: identity(t), delegate: identity(t), caller: identity(t),
		head: policy.Head{
			Network: "lab-1", Audience: pub(identity(t)), Generation: 1,
			NotBefore: now - 120, Expires: now + 600, Bindings: []policy.Binding{b},
		},
	}
}

type record interface{ Payload() ([]byte, error) }

func payload(t testing.TB, r record) []byte {
	t.Helper()
	raw, err := r.Payload()
	if err != nil {
		t.Fatal("cannot encode synthetic policy")
	}
	return raw
}

func seal(t testing.TB, key ed25519.PrivateKey, r record) []byte {
	t.Helper()
	sig, err := records.Seal(key, payload(t, r))
	if err != nil {
		t.Fatal("cannot seal synthetic policy")
	}
	return sig
}

func digest(t testing.TB, r record) policy.Digest { return sha256.Sum256(payload(t, r)) }

func (f fixture) anchor(t testing.TB) policy.Anchor {
	return policy.Anchor{Network: f.head.Network, Audience: f.head.Audience, Owner: pub(f.owner), Generation: f.head.Generation, Head: digest(t, f.head)}
}

func (f fixture) evaluator(t testing.TB) *policy.Evaluator {
	t.Helper()
	e, err := policy.New(f.anchor(t), f.head, seal(t, f.owner, f.head), f.clock)
	if err != nil {
		t.Fatal("valid pinned head rejected", err)
	}
	return e
}

func (f fixture) next(t testing.TB) policy.Head {
	h := f.head
	h.Bindings = slices.Clone(h.Bindings)
	h.Previous = digest(t, h)
	h.Generation++
	return h
}

func (f fixture) grants(t testing.TB) (policy.Request, []policy.SignedGrant) {
	h := f.head
	parent := policy.Grant{
		Network: h.Network, Audience: h.Audience, Head: digest(t, h), Generation: h.Generation,
		ID: id(), Issuer: pub(f.owner), Subject: pub(f.delegate), NotBefore: h.NotBefore + 30, Expires: h.Expires - 60, Permission: h.Bindings[0],
	}
	parent.Permission.MaxDepth = 1
	leaf := parent
	leaf.Parent = digest(t, parent)
	leaf.ID = id()
	leaf.Issuer, leaf.Subject = parent.Subject, pub(f.caller)
	leaf.NotBefore += 30
	leaf.Expires -= 60
	leaf.Permission.MaxDepth = 0
	leaf.Permission.Maximum.InputBytes /= 2
	req := policy.Request{
		Network: h.Network, Audience: h.Audience, Principal: leaf.Subject, Generation: h.Generation,
		Phase: policy.Plan, Scope: leaf.Permission.Scope, Usage: leaf.Permission.Maximum,
	}
	return req, []policy.SignedGrant{
		{Grant: parent, Signature: seal(t, f.owner, parent)},
		{Grant: leaf, Signature: seal(t, f.delegate, leaf)},
	}
}

func allow(t testing.TB, e *policy.Evaluator, r policy.Request, chain []policy.SignedGrant) {
	t.Helper()
	if err := e.Check(t.Context(), r, chain); err != nil {
		t.Fatal("valid authorization denied", err)
	}
}

func deny(t testing.TB, e *policy.Evaluator, r policy.Request, chain []policy.SignedGrant) {
	t.Helper()
	if e.Check(t.Context(), r, chain) == nil {
		t.Fatal("unexpected authorization")
	}
}

func TestAllPhasesUseActualRequestLimitsAndIdentity(t *testing.T) {
	f := scenario(t)
	e := f.evaluator(t)
	req, chain := f.grants(t)
	for _, phase := range []policy.Phase{policy.Plan, policy.Admission, policy.Invocation, policy.Dispatch} {
		req.Phase = phase
		allow(t, e, req, chain)
	}
	for name, mutate := range map[string]func(*policy.Request){
		"network replay":           func(r *policy.Request) { r.Network = "other" },
		"audience replay":          func(r *policy.Request) { r.Audience = pub(f.owner) },
		"principal":                func(r *policy.Request) { r.Principal = pub(f.delegate) },
		"generation":               func(r *policy.Request) { r.Generation++ },
		"multiple phases":          func(r *policy.Request) { r.Phase = policy.Plan | policy.Dispatch },
		"unknown phase":            func(r *policy.Request) { r.Phase = 128 },
		"missing phase":            func(r *policy.Request) { r.Phase = 0 },
		"unbound":                  func(r *policy.Request) { r.Scope.Binding = "other" },
		"operation":                func(r *policy.Request) { r.Scope.Operation = policy.StartService },
		"data class":               func(r *policy.Request) { r.Scope.Class = policy.OwnerPrivate },
		"resource":                 func(r *policy.Request) { r.Scope.Resource = id() },
		"destination":              func(r *policy.Request) { r.Scope.Destination = id() },
		"input":                    func(r *policy.Request) { r.Usage.InputBytes++ },
		"reply":                    func(r *policy.Request) { r.Usage.ReplyBytes++ },
		"memory":                   func(r *policy.Request) { r.Usage.WasmMemoryBytes++ },
		"fuel":                     func(r *policy.Request) { r.Usage.Fuel++ },
		"fuel beyond JS precision": func(r *policy.Request) { r.Usage.Fuel = 1<<53 + 1 },
		"wall":                     func(r *policy.Request) { r.Usage.WallMS++ },
		"amount":                   func(r *policy.Request) { r.Usage.AmountMicrounits = 1 },
	} {
		t.Run(name, func(t *testing.T) { changed := req; mutate(&changed); deny(t, e, changed, chain) })
	}
}

func TestResignedDelegationsCannotWidenOrRebind(t *testing.T) {
	f := scenario(t)
	e := f.evaluator(t)
	req, chain := f.grants(t)
	allow(t, e, req, chain)
	p := chain[0].Grant
	for name, change := range map[string]func(*policy.Grant){
		"network":            func(g *policy.Grant) { g.Network = "lab-2" },
		"audience":           func(g *policy.Grant) { g.Audience = pub(f.owner) },
		"generation":         func(g *policy.Grant) { g.Generation++ },
		"head":               func(g *policy.Grant) { g.Head = id() },
		"missing id":         func(g *policy.Grant) { g.ID = policy.Digest{} },
		"repeated id":        func(g *policy.Grant) { g.ID = p.ID },
		"unlinked":           func(g *policy.Grant) { g.Parent = policy.Digest{} },
		"wrong parent":       func(g *policy.Grant) { g.Parent = sha256.Sum256(chain[0].Signature) },
		"issuer":             func(g *policy.Grant) { g.Issuer = pub(f.owner) },
		"zero subject":       func(g *policy.Grant) { g.Subject = policy.Key{} },
		"earlier start":      func(g *policy.Grant) { g.NotBefore = p.NotBefore - 1 },
		"later end":          func(g *policy.Grant) { g.Expires = p.Expires + 1 },
		"same depth":         func(g *policy.Grant) { g.Permission.MaxDepth = p.Permission.MaxDepth },
		"depth beyond limit": func(g *policy.Grant) { g.Permission.MaxDepth = 5 },
		"unknown phase":      func(g *policy.Grant) { g.Permission.Phases |= 128 },
		"binding":            func(g *policy.Grant) { g.Permission.Scope.Binding = "other" },
		"operation":          func(g *policy.Grant) { g.Permission.Scope.Operation = policy.StartService },
		"data class":         func(g *policy.Grant) { g.Permission.Scope.Class = policy.Ciphertext },
		"resource":           func(g *policy.Grant) { g.Permission.Scope.Resource = id() },
		"destination":        func(g *policy.Grant) { g.Permission.Scope.Destination = id() },
		"input":              func(g *policy.Grant) { g.Permission.Maximum.InputBytes = p.Permission.Maximum.InputBytes + 1 },
		"reply":              func(g *policy.Grant) { g.Permission.Maximum.ReplyBytes++ },
		"memory":             func(g *policy.Grant) { g.Permission.Maximum.WasmMemoryBytes++ },
		"fuel":               func(g *policy.Grant) { g.Permission.Maximum.Fuel++ },
		"deadline":           func(g *policy.Grant) { g.Permission.Maximum.WallMS++ },
		"spending":           func(g *policy.Grant) { g.Permission.Maximum.AmountMicrounits = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			altered := slices.Clone(chain)
			g := &altered[1].Grant
			change(g)
			altered[1].Signature = seal(t, f.delegate, *g)
			r := req
			r.Scope = g.Permission.Scope
			r.Principal = g.Subject
			// Actual usage remains within the original limits. The widened
			// grant itself must be rejected even if the request fits.
			deny(t, e, r, altered)
		})
	}
}

func TestEverySignatureAndParentLinkIsRequired(t *testing.T) {
	f := scenario(t)
	e := f.evaluator(t)
	r, chain := f.grants(t)
	allow(t, e, r, chain)
	for _, bad := range [][]policy.SignedGrant{nil, chain[:1], chain[1:], {chain[1], chain[0]}, {chain[0], chain[0], chain[1]}} {
		deny(t, e, r, bad)
	}
	for i := range chain {
		for _, sig := range [][]byte{nil, chain[i].Signature[:8], seal(t, f.caller, chain[i].Grant), seal(t, f.owner, f.head), make([]byte, records.MaxRecordBytes+1)} {
			changed := slices.Clone(chain)
			changed[i].Signature = sig
			deny(t, e, r, changed)
		}
	}
	changed := slices.Clone(chain)
	changed[1].Grant.Expires--
	deny(t, e, r, changed)
	changed[1].Signature = seal(t, f.delegate, changed[1].Grant)
	allow(t, e, r, changed)
	changed[1].Signature = bytes.Clone(changed[1].Signature)
	changed[1].Signature[len(changed[1].Signature)-1] ^= 1
	deny(t, e, r, changed)
	// A replacement parent must not inherit the original parent's children.
	changed = slices.Clone(chain)
	changed[0].Grant.ID = id()
	changed[0].Signature = seal(t, f.owner, changed[0].Grant)
	deny(t, e, r, changed)
}

func TestOwnerGrantMustAlsoAttenuateTheBinding(t *testing.T) {
	f := scenario(t)
	e := f.evaluator(t)
	r, chain := f.grants(t)
	p := chain[0].Grant
	r.Principal = p.Subject
	allow(t, e, r, chain[:1])
	for _, change := range []func(*policy.Grant){
		func(g *policy.Grant) { g.Parent = id() },
		func(g *policy.Grant) { g.Permission.MaxDepth = 3 },
		func(g *policy.Grant) { g.Permission.Maximum.InputBytes++ },
		func(g *policy.Grant) { g.NotBefore = f.head.NotBefore - 1 },
		func(g *policy.Grant) { g.Expires = f.head.Expires + 1 },
	} {
		g := p
		change(&g)
		deny(t, e, r, []policy.SignedGrant{{Grant: g, Signature: seal(t, f.owner, g)}})
	}
	// Narrow a parent to plan only, then bind and sign its child afresh.
	p.Permission.Phases = policy.Plan
	chain[0] = policy.SignedGrant{Grant: p, Signature: seal(t, f.owner, p)}
	chain[1].Grant.Parent = digest(t, p)
	chain[1].Signature = seal(t, f.delegate, chain[1].Grant)
	r.Principal = chain[1].Grant.Subject
	deny(t, e, r, chain)
	chain[1].Grant.Permission.Phases = policy.Plan
	chain[1].Signature = seal(t, f.delegate, chain[1].Grant)
	allow(t, e, r, chain)
	r.Phase = policy.Dispatch
	deny(t, e, r, chain)
}

func TestInitialPolicyNeedsAnIndependentPinAndOwner(t *testing.T) {
	f := scenario(t)
	a := f.anchor(t)
	sig := seal(t, f.owner, f.head)
	for _, bad := range [][]byte{nil, seal(t, f.delegate, f.head), sig[1:]} {
		if _, err := policy.New(a, f.head, bad, f.clock); err == nil {
			t.Fatal("untrusted initial signature")
		}
	}
	for _, change := range []func(*policy.Anchor){
		func(a *policy.Anchor) { a.Head = id() },
		func(a *policy.Anchor) { a.Owner = pub(f.caller) },
		func(a *policy.Anchor) { a.Generation++ },
		func(a *policy.Anchor) { a.Network = "other" },
		func(a *policy.Anchor) { a.Audience = pub(f.caller) },
	} {
		pin := a
		change(&pin)
		if _, err := policy.New(pin, f.head, sig, f.clock); err == nil {
			t.Fatal("untrusted pin")
		}
	}
	if _, err := policy.New(a, f.head, sig, nil); err == nil {
		t.Fatal("missing clock")
	}
}

func TestSignedInitialBindingsFailClosed(t *testing.T) {
	for name, change := range map[string]func(*policy.Head){
		"missing binding": func(h *policy.Head) { h.Bindings = nil },
		"duplicate name": func(h *policy.Head) {
			other := h.Bindings[0]
			other.Scope.Resource = id()
			h.Bindings = append(h.Bindings, other)
		},
		"no name":                  func(h *policy.Head) { h.Bindings[0].Scope.Binding = "" },
		"not a slug":               func(h *policy.Head) { h.Bindings[0].Scope.Binding = "Network/Admin" },
		"zero resource":            func(h *policy.Head) { h.Bindings[0].Scope.Resource = policy.Digest{} },
		"zero destination":         func(h *policy.Head) { h.Bindings[0].Scope.Destination = policy.Digest{} },
		"unsupported operation":    func(h *policy.Head) { h.Bindings[0].Scope.Operation = 99 },
		"query dispatch":           func(h *policy.Head) { h.Bindings[0].Scope.Operation = policy.Query },
		"owner data":               func(h *policy.Head) { h.Bindings[0].Scope.Class = policy.OwnerPrivate },
		"ciphertext":               func(h *policy.Head) { h.Bindings[0].Scope.Class = policy.Ciphertext },
		"price":                    func(h *policy.Head) { h.Bindings[0].Maximum.AmountMicrounits = 1 },
		"invalid wall limit":       func(h *policy.Head) { h.Bindings[0].Maximum.WallMS = 60001 },
		"fuel above engine limit":  func(h *policy.Head) { h.Bindings[0].Maximum.Fuel = 1_000_000_001 },
		"fuel beyond JS precision": func(h *policy.Head) { h.Bindings[0].Maximum.Fuel = 1<<53 + 1 },
		"unknown phases":           func(h *policy.Head) { h.Bindings[0].Phases |= 128 },
		"empty phases":             func(h *policy.Head) { h.Bindings[0].Phases = 0 },
		"too many delegations":     func(h *policy.Head) { h.Bindings[0].MaxDepth = 5 },
		"initial predecessor":      func(h *policy.Head) { h.Previous = id() },
		"zero generation":          func(h *policy.Head) { h.Generation = 0 },
		"invalid network":          func(h *policy.Head) { h.Network = "/bad" },
		"invalid audience":         func(h *policy.Head) { h.Audience = policy.Key{} },
		"expired":                  func(h *policy.Head) { h.Expires = 1_800_000_000 },
		"not live":                 func(h *policy.Head) { h.NotBefore = 1_800_000_001 },
	} {
		t.Run(name, func(t *testing.T) {
			f := scenario(t)
			change(&f.head)
			if _, err := policy.New(f.anchor(t), f.head, seal(t, f.owner, f.head), f.clock); err == nil {
				t.Fatal("accepted invalid head")
			}
		})
	}
	h := scenario(t).head
	h.Bindings = make([]policy.Binding, policy.MaxBindings+1)
	if _, err := h.Payload(); err == nil {
		t.Fatal("unbounded binding set")
	}
}

func TestMaximumDelegationChain(t *testing.T) {
	f := scenario(t)
	f.head.Bindings[0].MaxDepth = 4
	e := f.evaluator(t)
	r, pair := f.grants(t)
	g := pair[0].Grant
	issuer := f.owner
	var chain []policy.SignedGrant
	for remaining := 4; remaining >= -1; remaining-- {
		next := identity(t)
		g.ID = id()
		g.Issuer, g.Subject = pub(issuer), pub(next)
		g.Permission.MaxDepth = uint8(max(remaining, 0))
		chain = append(chain, policy.SignedGrant{Grant: g, Signature: seal(t, issuer, g)})
		r.Principal = g.Subject
		if remaining >= 0 {
			allow(t, e, r, chain)
		} else {
			deny(t, e, r, chain)
		}
		g.Parent = digest(t, g)
		issuer = next
	}
}

func TestPreviewDoesNotSurviveExpiry(t *testing.T) {
	f := scenario(t)
	r, chain := f.grants(t)
	g := chain[1].Grant
	// Set the initial time before opening the evaluator. A running
	// evaluator independently refuses a clock that moves backwards.
	f.clock.Advance(time.Unix(g.NotBefore, 0).Sub(f.clock.Now()) - time.Nanosecond)
	e := f.evaluator(t)
	deny(t, e, r, chain)
	f.clock.Advance(time.Nanosecond)
	allow(t, e, r, chain)
	f.clock.Advance(time.Unix(g.Expires, 0).Sub(f.clock.Now()) - time.Nanosecond)
	allow(t, e, r, chain)
	r.Phase = policy.Dispatch
	f.clock.Advance(time.Nanosecond)
	deny(t, e, r, chain)
}

func TestOnlyOneSignedSuccessorCanInvalidateAPreview(t *testing.T) {
	f := scenario(t)
	e := f.evaluator(t)
	r, chain := f.grants(t)
	allow(t, e, r, chain)
	next := f.next(t)
	sig := seal(t, f.owner, next)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(e.Check(ctx, r, chain), context.Canceled) || !errors.Is(e.Advance(ctx, next, sig), context.Canceled) {
		t.Fatal("cancellation lost")
	}
	for _, change := range []func(*policy.Head){
		func(h *policy.Head) { h.Generation++ },
		func(h *policy.Head) { h.Previous = id() },
		func(h *policy.Head) { h.Network = "other" },
		func(h *policy.Head) { h.Audience = pub(f.delegate) },
		func(h *policy.Head) { h.Expires = f.clock.Now().Unix() },
	} {
		bad := next
		change(&bad)
		if e.Advance(t.Context(), bad, seal(t, f.owner, bad)) == nil {
			t.Fatal("invalid successor")
		}
	}
	for _, bad := range [][]byte{nil, seal(t, f.owner, f.head), seal(t, f.delegate, next)} {
		if e.Advance(t.Context(), next, bad) == nil {
			t.Fatal("unauthorized successor")
		}
	}
	allow(t, e, r, chain)
	var accepted atomic.Int32
	t.Run("concurrent", func(t *testing.T) {
		for range 2 {
			t.Run("advance", func(t *testing.T) {
				t.Parallel()
				if e.Advance(t.Context(), next, sig) == nil {
					accepted.Add(1)
				}
			})
		}
		for range 8 {
			t.Run("check", func(t *testing.T) {
				t.Parallel()
				wrong := r
				wrong.Scope.Destination = id()
				for range 4 {
					deny(t, e, wrong, chain)
					if accepted.Load() != 0 {
						deny(t, e, r, chain)
					} else {
						// Either the preview or its revocation may linearize first.
						_ = e.Check(t.Context(), r, chain)
					}
				}
			})
		}
	})
	if accepted.Load() != 1 {
		t.Fatal("did not serialize competing advances")
	}
	if e.Advance(t.Context(), next, sig) == nil {
		t.Fatal("successor replay")
	}
	r.Phase = policy.Dispatch
	deny(t, e, r, chain)
	r.Generation = next.Generation
	deny(t, e, r, chain)
	f.head = next
	fresh, newChain := f.grants(t)
	fresh.Phase = policy.Dispatch
	allow(t, e, fresh, newChain)
}

func TestCallerCannotMutateActiveBindingArrays(t *testing.T) {
	f := scenario(t)
	e := f.evaluator(t)
	r, chain := f.grants(t)
	f.head.Bindings[0].Scope.Resource = id()
	allow(t, e, r, chain)
}
