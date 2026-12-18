package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"
)

func successor(t *testing.T, f fixture) fixture {
	t.Helper()
	f.review.Generation++
	f.review.Previous = f.pin.Digest
	f.review.Issued = f.review.Expires
	f.review.Expires += 60
	f.approve(t)
	return f
}

func TestHistoryExpiredAncestorsAndExactHead(t *testing.T) {
	first := makeFixture(t, 64)
	second := successor(t, first)
	last := successor(t, second)
	head := last.verified(t)
	now := time.Unix(head.Issued(), 0)
	prior := [][]byte{first.envelope, second.envelope}
	want := []Pin{first.pin, second.pin}
	var h History
	for range 2 {
		var err error
		h, err = VerifyHistory(t.Context(), last.plan, head, first.pin.Digest, prior, now)
		must(t, err)
		if !slices.Equal(h.Ancestors(head.Pin()), want) {
			t.Fatal("wrong ancestry order")
		}
	}
	// Historical verification cannot make an expired release current.
	deny(t, first.plan, first.pin, first.envelope, now)
	deny(t, second.plan, second.pin, second.envelope, now)
	for _, mutate := range []func(*Pin){
		func(p *Pin) { p.Network = "other" },
		func(p *Pin) { p.Owner[0] ^= 1 },
		func(p *Pin) { p.Agent[0] ^= 1 },
		func(p *Pin) { p.Generation++ },
		func(p *Pin) { p.Digest[0] ^= 1 },
	} {
		p := head.Pin()
		mutate(&p)
		if h.Ancestors(p) != nil {
			t.Fatal("ancestry accepted a different head")
		}
	}
	clear(prior[0])
	clear(prior)
	clear(last.plan.Author.RequestableEffects)
	clear(h.Ancestors(head.Pin()))
	if !slices.Equal(h.Ancestors(head.Pin()), want) || (History{}).Ancestors(Pin{}) != nil {
		t.Fatal("history retained caller state or exposed mutable pins")
	}
}

func TestHistoryRejectsBrokenChains(t *testing.T) {
	first := makeFixture(t, 64)
	second := successor(t, first)
	last := successor(t, second)
	head := last.verified(t)
	now := time.Unix(head.Issued(), 0)
	prior := [][]byte{first.envelope, second.envelope}
	fork := second
	fork.review.Evidence[0] ^= 1
	fork.approve(t)
	fork.verified(t)
	changed := bytes.Clone(second.envelope)
	changed[len(changed)-1] ^= 1
	for name, input := range map[string][][]byte{
		"empty":         nil,
		"skipped":       {second.envelope},
		"missing":       {first.envelope, nil},
		"duplicate":     {first.envelope, first.envelope},
		"out of order":  {second.envelope, first.envelope},
		"fork":          {first.envelope, fork.envelope},
		"head included": {first.envelope, second.envelope, last.envelope},
		"signature":     {first.envelope, changed},
		"wrong signer":  {seal(t, owner(2), first.raw), second.envelope},
		"unsigned":      {first.envelope, second.raw},
		"truncated":     {first.envelope[:12], second.envelope},
		"oversize":      {make([]byte, MaxEnvelope+1), second.envelope},
		"trailing":      {append(bytes.Clone(first.envelope), 0), second.envelope},
	} {
		t.Run(name, func(t *testing.T) {
			h, err := VerifyHistory(t.Context(), last.plan, head, first.pin.Digest, input, now)
			invalid(t, err)
			if h.Ancestors(head.Pin()) != nil {
				t.Fatal("failed verification exposed a partial result")
			}
		})
	}
	for _, wrong := range [][32]byte{{}, second.pin.Digest, sha256.Sum256(first.envelope)} {
		_, err := VerifyHistory(t.Context(), last.plan, head, wrong, prior, now)
		invalid(t, err)
	}
	for _, outside := range []time.Time{now.Add(-time.Nanosecond), time.Unix(head.Expires(), 0)} {
		_, err := VerifyHistory(t.Context(), last.plan, head, first.pin.Digest, prior, outside)
		invalid(t, err)
	}
	_, err := VerifyHistory(t.Context(), last.plan, Verified{}, first.pin.Digest, prior, now)
	invalid(t, err)
	last.plan.Author.Policy = "other-policy"
	last.approve(t)
	_, err = VerifyHistory(t.Context(), first.plan, last.verified(t), first.pin.Digest, prior, now)
	invalid(t, err)
}

func TestHistoryChecksSignedScopeAndIssuanceOrder(t *testing.T) {
	first := makeFixture(t, 64)
	second := successor(t, first)
	last := successor(t, second)
	now := time.Unix(last.review.Issued+5, 0)
	// Re-sign the head over the modified predecessor. A verifier checking
	// signatures and hashes alone would accept these substitutions.
	check := func(t *testing.T, b body) error {
		t.Helper()
		raw := canonical(t, b)
		f := last
		f.review.Previous = sha256.Sum256(raw)
		f.approve(t)
		_, err := VerifyHistory(t.Context(), first.plan, f.verified(t), first.pin.Digest,
			[][]byte{first.envelope, seal(t, first.key, raw)}, now)
		return err
	}
	for name, change := range map[string]func(*body){
		"scope":          func(b *body) { b.Domain = "bunker/paper-activation" },
		"network":        func(b *body) { b.Network = "other" },
		"owner":          func(b *body) { b.Owner = [32]byte(owner(2).Public().(ed25519.PublicKey)) },
		"agent":          func(b *body) { b.Agent[1] ^= 1 },
		"plan":           func(b *body) { b.Plan[31] ^= 1 },
		"generation":     func(b *body) { b.Generation++ },
		"broken link":    func(b *body) { b.Previous[31] ^= 1 },
		"no link":        func(b *body) { b.Previous = [32]byte{} },
		"before genesis": func(b *body) { b.Issued = first.review.Issued - 1 },
		"after head":     func(b *body) { b.Issued, b.Expires = last.review.Issued+1, last.review.Issued+2 },
		"bad expiry":     func(b *body) { b.Expires = b.Issued },
	} {
		t.Run(name, func(t *testing.T) {
			b := second.record
			change(&b)
			invalid(t, check(t, b))
		})
	}
	b := second.record
	b.Issued, b.Expires = last.review.Issued, last.review.Expires
	must(t, check(t, b))
}

func TestHistoryBoundsAndCancellation(t *testing.T) {
	f := makeFixture(t, 8)
	genesis := f.pin.Digest
	var prior [][]byte
	for i := 1; i <= MaxHistory+1; i++ {
		prior = append(prior, f.envelope)
		f = successor(t, f)
		if i != 1 && i < MaxHistory {
			continue
		}
		head := f.verified(t)
		now := time.Unix(head.Issued(), 0)
		h, err := VerifyHistory(t.Context(), f.plan, head, genesis, prior, now)
		if i > MaxHistory {
			invalid(t, err)
			continue
		}
		must(t, err)
		if got := h.Ancestors(head.Pin()); len(got) != i || got[i-1].Digest != head.Previous() {
			t.Fatal("unexpected history length or predecessor")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		stopped, err := VerifyHistory(ctx, f.plan, head, genesis, prior, now)
		if !errors.Is(err, context.Canceled) || stopped.Ancestors(head.Pin()) != nil {
			t.Fatal("canceled verification", err)
		}
	}
}
