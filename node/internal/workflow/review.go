package workflow

import (
	"context"
	"errors"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

// Review is for a trusted local caller that has explicitly enabled
// inspection. It cannot authorize work or open any recipient connection.
// Only one replay may run at a time, within the ordinary four-call limit.
func (s *Service) Review(ctx context.Context) (Review, error) {
	if err := ctx.Err(); err != nil {
		return Review{}, err
	}
	if s == nil || s.journal == nil || s.policy == nil || len(s.bindings) == 0 {
		return Review{}, ErrDenied
	}
	select {
	case s.review <- struct{}{}:
		defer func() { <-s.review }()
	default:
		return Review{}, ErrLimit
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return Review{}, ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	result, err := s.reviewCurrent(ctx)
	if ctx.Err() != nil {
		return Review{}, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, ErrDenied) {
			return Review{}, ErrDenied
		}
		return Review{}, mapError(err)
	}
	return result, nil
}

func (s *Service) reviewCurrent(ctx context.Context) (Review, error) {
	started := s.clock.Now().Unix()
	grants := make([]policy.Grant, 0, len(s.bindings))
	for _, name := range []string{Email, Model, Repository} {
		b := s.bindings[name]
		if b == nil {
			continue
		}
		if b.scope.Binding != name || s.policy.ValidateWorkflowEnrollment(ctx, s.subject, b.scope, b.grant) != nil {
			return Review{}, ErrDenied
		}
		g, err := records.OpenTyped[grantEnvelope](b.grant, s.anchor.Owner[:])
		if err != nil || g.Domain != "bunker/capability-grant" || g.Major != 1 {
			return Review{}, ErrDenied
		}
		grants = append(grants, g.Body)
	}
	if len(grants) != len(s.bindings) {
		return Review{}, ErrDenied
	}

	// Retain only the phase and its deadline. A request can expire while
	// other slots are being authenticated, including a completed request.
	type sample struct {
		phase   string
		expires int64
	}
	var live []sample
	err := s.journal.VisitCurrent(ctx, func(id policy.Digest, entry storage.WorkflowEntry) error {
		op, err := s.authenticate(id, entry.Request)
		if err != nil {
			return ErrDenied
		}
		if op.call.Expires <= s.clock.Now().Unix() {
			return nil
		}
		if s.policy.CheckRecords(ctx, op.request, [][]byte{op.binding.grant}) != nil {
			return ErrDenied
		}
		if entry.Phase == Cancelled {
			if op.call.NotBefore == 0 {
				return ErrDenied
			}
			return nil
		}
		if entry.Phase == Pending {
			if op.call.Binding != Email || entry.Approval != nil {
				return ErrDenied
			}
		} else {
			wire, err := s.dispatchPacket(op, entry)
			if err != nil {
				return ErrDenied
			}
			defer clear(wire)
			if entry.Phase == Completed {
				reply, err := op.completion(wire, entry.Reply)
				clear(reply)
				if err != nil {
					return ErrDenied
				}
			}
		}
		live = append(live, sample{entry.Phase, op.call.Expires})
		return nil
	})
	if err != nil {
		return Review{}, err
	}

	// Recheck the signed grants and live head after releasing the DB
	// snapshot. Regressions and an expired or rotated head fail the read.
	var result Review
	now := s.clock.Now().Unix()
	if now < started {
		return Review{}, ErrDenied
	}
	for _, g := range grants {
		b := s.bindings[g.Permission.Scope.Binding]
		if s.policy.ValidateWorkflowEnrollment(ctx, s.subject, b.scope, b.grant) != nil {
			return Review{}, ErrDenied
		}
		state := "current"
		switch {
		case now < g.NotBefore:
			state = "future"
		case now >= g.Expires:
			state = "expired"
		}
		result.Grants = append(result.Grants, GrantStatus{b.scope.Binding, state, uint64(g.Expires)})
	}
	for _, item := range live {
		if now >= item.expires {
			continue
		}
		switch item.phase {
		case Pending:
			result.Pending++
		case Queued:
			result.Queued++
		case Uncertain:
			result.Uncertain++
		case Completed:
			result.Completed++
		default:
			return Review{}, ErrDenied
		}
	}
	return result, nil
}
