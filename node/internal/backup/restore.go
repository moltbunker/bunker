//go:build darwin || linux

package backup

import (
	"context"
	"errors"
	"math"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/storage"
)

// FromProviders supplies an ordered chain to a trusted journal's RestoreFrom.
// The caller retains the immutable plan until RestoreFrom returns. The
// recipient key stays in the journal and is never needed for transfer.
func FromProviders(host *p2p.Host, plan []RemoteRevision, clock func() time.Time) storage.RestoreSource {
	return func(ctx context.Context, anchor policy.Anchor, head storage.RestoreHead) ([]recovery.Link, error) {
		if host == nil || host.NetworkID() != anchor.Network || clock == nil || len(plan) == 0 || uint64(len(plan)) != head.Revision {
			return nil, recovery.ErrPlacement
		}
		// Check the entire plan, including the final independently retained
		// envelope, before revealing any object request to either provider.
		previous := recovery.Genesis(head.Stream)
		now := clock().Unix()
		expires := int64(math.MaxInt64)
		budget := uint64(storage.MaxRestoreBytes)
		for i, r := range plan {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			p := r.Agreement.Placement()
			if !r.Agreement.Active(now) || p.Network != anchor.Network || p.Owner != anchor.Owner || p.Stream != head.Stream ||
				p.Revision != uint64(i+1) || p.Revision != r.Pin.Revision || r.Pin.Previous != previous || r.Pin.Event == (policy.Digest{}) {
				return nil, recovery.ErrPlacement
			}
			authority, err := recovery.Verify(anchor, r.Pin.Authority, r.Approval)
			if err != nil || authority.Stream != head.Stream || now < authority.NotBefore || now >= authority.Expires ||
				(authority.HistoricalEvent != nil && *authority.HistoricalEvent != r.Pin.Event) {
				return nil, policy.ErrDenied
			}
			size := p.Size - 4 + uint64(len(r.Approval))
			if size > budget {
				return nil, recovery.ErrCheckpoint
			}
			budget -= size
			expires = min(expires, authority.Expires)
			previous = p.Checkpoint
		}
		if previous != head.Envelope {
			return nil, recovery.ErrCheckpoint
		}
		// Keep a single time floor across chunks and providers. A clock
		// rollback or an expired authority invalidates the entire attempt.
		invalid := false
		readTime := func() time.Time {
			t := clock()
			if invalid || t.Unix() < now || t.Unix() >= expires {
				invalid = true
				return time.Time{}
			}
			now = t.Unix()
			return t
		}
		links := make([]recovery.Link, len(plan))
		for i, r := range plan {
			var failures error
			for j, contact := range r.Contacts {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if !r.Agreement.Active(readTime().Unix()) {
					return nil, recovery.ErrPlacement
				}
				hold, err := r.Agreement.Hold(uint8(j + 2))
				if err != nil {
					return nil, err
				}
				// Reserve time for C if B stops answering.
				limit := 15 * time.Second
				if until, ok := ctx.Deadline(); ok && j == 0 {
					limit = min(limit, time.Until(until)/2)
				}
				attempt, cancel := context.WithTimeout(ctx, limit)
				obj, err := Fetch(attempt, host, contact, hold, readTime)
				cancel()
				if err != nil {
					failures = errors.Join(failures, err)
					continue
				}
				links[i] = recovery.Link{Pin: r.Pin, Approval: r.Approval, Object: obj}
				failures = nil
				break
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if failures != nil {
				return nil, failures
			}
		}
		return links, nil
	}
}
