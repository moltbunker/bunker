package release

import (
	"context"
	"slices"
	"time"

	"bunker.local/node/internal/manifest"
)

// VerifyHistory checks a complete, ascending sequence of owner approvals
// against two independently trusted endpoints. Earlier approvals may have
// expired or never been activated. Recheck the live head and its activation
// separately when enrolling or using a reader.
func VerifyHistory(ctx context.Context, plan manifest.Plan, head Verified, genesis [32]byte, prior [][]byte, now time.Time) (History, error) {
	if err := ctx.Err(); err != nil {
		return History{}, err
	}
	pin := head.Pin()
	if len(prior) == 0 || len(prior) > MaxHistory || pin.Generation != uint64(len(prior))+1 ||
		genesis == [32]byte{} || head.Valid(pin, now) != nil || !head.record.matches(plan) {
		return History{}, ErrInvalid
	}

	// Walk backwards so each expected digest comes from a signed successor.
	// The signer, agent, network and plan stay fixed throughout the chain.
	ancestors := make([]Pin, len(prior))
	components := make([][32]byte, len(prior))
	seen := map[[32]byte]bool{pin.Digest: true}
	expected := pin
	previous, issued := head.Previous(), head.Issued()
	for i := len(prior) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return History{}, err
		}
		if seen[previous] || (i == 0 && previous != genesis) {
			return History{}, ErrInvalid
		}
		expected.Generation = uint64(i + 1)
		expected.Digest = previous
		b, err := openBody(plan, expected, prior[i])
		// Generation orders reviews that occur in the same Unix second.
		if err != nil || b.Issued > issued {
			return History{}, ErrInvalid
		}
		ancestors[i] = expected
		components[i] = b.Component
		seen[previous] = true
		previous, issued = b.Previous, b.Issued
	}
	if err := ctx.Err(); err != nil {
		return History{}, err
	}
	return History{head: pin, ancestors: ancestors, components: components}, nil
}

// CheckChange binds a proposed generation to the operator's current release.
// Reusing earlier bytes across a change requires an explicit rollback target.
// VerifyHistory already enforces a single plan, interface and owner throughout.
func (h History) CheckChange(candidate Verified, current, rollbackTo [32]byte, now time.Time) (ChangeKind, error) {
	n := len(h.ancestors)
	if n == 0 || n != len(h.components) || h.head != candidate.Pin() || !candidate.CanStart() ||
		candidate.Valid(h.head, now) != nil || current == [32]byte{} || h.ancestors[n-1].Digest != current ||
		candidate.Previous() != current {
		return "", ErrInvalid
	}
	component := candidate.Component()
	if component == h.components[n-1] {
		if rollbackTo != [32]byte{} {
			return "", ErrInvalid
		}
		return Renewal, nil
	}
	for i, prior := range h.ancestors[:n-1] {
		if h.components[i] == component {
			if rollbackTo == [32]byte{} {
				return "", ErrInvalid
			}
			if prior.Digest == rollbackTo {
				return Rollback, nil
			}
		}
	}
	if rollbackTo != [32]byte{} {
		return "", ErrInvalid
	}
	return Update, nil
}

// Ancestors returns independent pins from genesis through the head's
// predecessor. A zero history or a different head always returns nil.
func (h History) Ancestors(pin Pin) []Pin {
	if h.head != pin || len(h.ancestors) == 0 {
		return nil
	}
	return slices.Clone(h.ancestors)
}
