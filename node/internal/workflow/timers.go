package workflow

import (
	"context"
	"errors"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage"
)

const maxTimers = 16

func (s *Service) notifyTimer() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Only the enrolled service can create timers. Serialize the capacity check
// and insertion. Cancellation and completion can only reduce the live count.
func (s *Service) schedule(ctx context.Context, op operation, entry storage.WorkflowEntry) error {
	select {
	case s.scheduling <- struct{}{}:
		defer func() { <-s.scheduling }()
	case <-ctx.Done():
		return ctx.Err()
	}
	id := op.call.Operation
	// A replay after the deadline must still recover the original record.
	if _, err := s.journal.Get(ctx, id); err == nil {
		return nil
	} else if !errors.Is(err, storage.ErrWorkflowMissing) {
		return mapError(err)
	}
	live := 0
	err := s.visitTimers(ctx, func(_ policy.Digest, _ int64, _ bool) { live++ })
	if err != nil {
		return err
	}
	if live >= maxTimers {
		return ErrLimit
	}
	delay := time.Unix(op.call.NotBefore, 0).Sub(s.clock.Now())
	if delay < time.Minute || delay > 30*24*time.Hour {
		return ErrDenied
	}
	if err := s.change(ctx, op, policy.Admission, "", entry); err != nil {
		return err
	}
	if entry.Phase == Queued {
		s.notifyTimer()
	}
	return nil
}

// Retain only the operation ID and due time. Never perform connector I/O
// while the journal snapshot is held. Do authenticates the call again.
func (s *Service) visitTimers(ctx context.Context, visit func(policy.Digest, int64, bool)) error {
	now := s.clock.Now().Unix()
	err := s.journal.VisitCurrent(ctx, func(id policy.Digest, entry storage.WorkflowEntry) error {
		if entry.Phase != Pending && entry.Phase != Queued {
			return nil
		}
		op, err := s.authenticate(id, entry.Request)
		if err != nil {
			return err
		}
		if op.call.NotBefore != 0 && op.call.Expires > now {
			visit(id, op.call.NotBefore, entry.Phase == Queued)
		}
		return nil
	})
	return mapError(err)
}

// RunTimers resumes explicitly scheduled work on each owner boot. The
// caller admits each dispatch through the ordinary daemon drain gate.
func (s *Service) RunTimers(ctx context.Context, dispatch func(context.Context, policy.Digest)) {
	for ctx.Err() == nil {
		now := s.clock.Now()
		next := now.Add(time.Minute)
		var due []policy.Digest
		err := s.visitTimers(ctx, func(id policy.Digest, at int64, queued bool) {
			if !queued {
				return
			}
			if at <= now.Unix() {
				due = append(due, id)
			} else if deadline := time.Unix(at, 0); deadline.Before(next) {
				next = deadline
			}
		})
		if err == nil {
			for _, id := range due {
				if ctx.Err() != nil {
					return
				}
				dispatch(ctx, id)
			}
		}
		// Only queued calls can be retried. The journal's atomic claim
		// prevents a second send after a lost reply or an interrupted boot.
		wait := next.Sub(s.clock.Now())
		if err != nil || len(due) != 0 {
			wait = min(wait, 2*time.Second)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-s.wake:
		case <-timer.C:
		}
		timer.Stop()
	}
}
