package build

import (
	"context"
	"errors"
	"sync"
	"time"

	"bunker.local/node/internal/policy"
)

// Timers bound the interval and local I/O only. The evaluator's clock is
// the sole source of time for head, grant and rollback checks.
const (
	bootAuthorityInterval = 100 * time.Millisecond
	bootAuthorityTimeout  = 250 * time.Millisecond
)

func (s *admission) checkBootAuthority(ctx context.Context) error {
	check, cancel := context.WithTimeout(ctx, bootAuthorityTimeout)
	defer cancel()
	err := s.checkCurrent(check, s.evaluator)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case check.Err() != nil:
		return ErrEnvironment
	case err == nil:
		return nil
	case errors.Is(err, policy.ErrStale):
		return policy.ErrStale
	case errors.Is(err, policy.ErrDenied):
		return policy.ErrDenied
	default:
		// Never forward database diagnostics or local paths.
		return ErrEnvironment
	}
}

// watchBootAuthority ties staging and the foreground VM to the durable
// checkpoint and the exact invocation grant. The caller must join the watch
// after cleanup and withhold all output if the final check fails.
func (s *admission) watchBootAuthority(parent context.Context) (context.Context, func() error, error) {
	if err := s.checkBootAuthority(parent); err != nil {
		return nil, nil, err
	}
	ctx, revoke := context.WithCancelCause(parent)
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(bootAuthorityInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
			}
			// A stalled database must not keep the guest running while
			// the driver unwinds a canceled transaction. Join the watchdog
			// before checking again or returning from this goroutine.
			fired := make(chan struct{})
			timer := time.AfterFunc(bootAuthorityTimeout, func() {
				revoke(ErrEnvironment)
				close(fired)
			})
			err := s.checkBootAuthority(ctx)
			if !timer.Stop() {
				<-fired
				return
			}
			if err != nil {
				revoke(err)
				return
			}
		}
	}()
	finish := sync.OnceValue(func() error {
		close(stop)
		<-stopped
		defer revoke(nil)
		if err := parent.Err(); err != nil {
			return err
		}
		if err := context.Cause(ctx); err != nil {
			return err
		}
		// Cover changes after the last tick, even on a short refusal.
		return s.checkBootAuthority(ctx)
	})
	return ctx, finish, nil
}
