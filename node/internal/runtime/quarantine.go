package runtime

import (
	"context"
	"errors"
	"sync"
	"time"

	"bunker.local/node/internal/policy"
	wire "bunker.local/node/internal/rpc/workerv1"
)

const (
	quarantineThreshold = 3
	quarantineWindow    = 5 * time.Minute
	trackedWorkloads    = 256
)

type workloadKey struct{ workload, component policy.Digest }

type strikes struct {
	active, count int
	until         time.Time
}

// Bounded and scoped to one supervisor. A full table refuses new identities
// instead of allowing an attacker to evict a live quarantine.
type quarantine struct {
	mu      sync.Mutex
	clock   policy.Clock
	last    time.Time
	entries map[workloadKey]*strikes
}

func (q *quarantine) now() time.Time {
	now := time.Now()
	if q.clock != nil {
		now = q.clock.Now()
	}
	if now.After(q.last) {
		q.last = now
	}
	return q.last
}

// counts omits elapsed penalties just as the next admission would. Reading
// the counters never releases a live quarantine or consumes a tracking slot.
func (q *quarantine) counts() (strikes, quarantined uint32) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	for _, entry := range q.entries {
		if !now.Before(entry.until) {
			continue
		}
		if entry.count >= quarantineThreshold {
			quarantined++
		} else if entry.count > 0 {
			strikes++
		}
	}
	return strikes, quarantined
}

func (q *quarantine) begin(k workloadKey) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	for key, e := range q.entries {
		if !e.until.IsZero() && !now.Before(e.until) {
			e.count, e.until = 0, time.Time{}
			if e.active == 0 {
				delete(q.entries, key)
			}
		}
	}
	e := q.entries[k]
	if e == nil {
		if len(q.entries) >= trackedWorkloads {
			return ErrTracking
		}
		if q.entries == nil {
			q.entries = make(map[workloadKey]*strikes)
		}
		e = &strikes{}
		q.entries[k] = e
	}
	if e.count >= quarantineThreshold {
		return ErrQuarantine
	}
	e.active++
	return nil
}

type outcome uint8

const (
	neutral outcome = iota
	healthy
	violation
)

func classify(result *wire.Result, err error) outcome {
	if err != nil {
		if errors.Is(err, ErrMemory) || errors.Is(err, ErrWatchdog) {
			return violation
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, ErrIsolation) || errors.Is(err, ErrPressure) {
			return neutral
		}
		if errors.Is(err, ErrDenied) || errors.Is(err, ErrOutput) || errors.Is(err, ErrProtocol) ||
			errors.Is(err, ErrWorker) {
			return violation
		}
		return neutral
	}
	if result.GetDecision() != nil {
		return healthy
	}
	switch result.GetFailure() {
	case wire.Failure_FAILURE_LIMIT, wire.Failure_FAILURE_TRAP, wire.Failure_FAILURE_INVALID_ARTIFACT:
		return violation
	default:
		return neutral
	}
}

func (q *quarantine) finish(k workloadKey, status outcome) {
	q.mu.Lock()
	defer q.mu.Unlock()
	e := q.entries[k]
	e.active--
	now := q.now()
	// A late completion cannot cancel or prolong an active quarantine.
	if e.count >= quarantineThreshold && now.Before(e.until) {
		return
	}
	if !now.Before(e.until) {
		e.count = 0
	}
	switch status {
	case healthy:
		e.count = 0
	case violation:
		e.count++
		e.until = now.Add(quarantineWindow)
	}
	if e.count == 0 && e.active == 0 {
		delete(q.entries, k)
	}
}
