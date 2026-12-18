//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"errors"
	"time"

	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
)

// Close leaves durable obligations in the profile. Drain first if any jobs
// remain held so this scheduler cannot be reused without full reconciliation.
func (m *Manager) Close() error {
	m.once.Do(func() {
		m.serial <- struct{}{}
		defer m.leave()
		if m.timer != nil {
			m.timer.Stop()
		}
		if len(m.held) > 0 {
			m.config.Capacity.Drain()
		}
		m.end()
		for _, e := range m.held {
			e.batch.Release()
		}
		clear(m.held)
	})
	return nil
}

func (m *Manager) schedule() error {
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	if len(m.held) == 0 {
		return nil
	}
	var next int64
	for _, e := range m.held {
		if next == 0 || e.record.EndsMS < next {
			next = e.record.EndsMS
		}
	}
	now := m.config.Now()
	delay := time.Duration(max(0, next-max(m.last, now.UnixMilli()))) * time.Millisecond
	if m.config.ClockError != 0 && !m.validClock(now) {
		delay = 0
	}
	m.timer = time.AfterFunc(delay, func() {
		ctx, cancel := context.WithTimeout(m.life, 3*time.Second)
		defer cancel()
		if err := m.Sweep(ctx); err != nil && !errors.Is(err, ErrClosed) && m.life.Err() == nil {
			m.config.Capacity.Drain()
			_ = m.Close()
		}
	})
	if m.clockLost.Load() {
		return storage.ErrLeaseClock
	}
	return nil
}

// InvalidateClock suspends scheduled work until a fresh boot. Serving,
// diagnostics and timers can detect a fault outside the inventory lock.
// Neither a new wall reading nor a new activation clears this latch.
func (m *Manager) InvalidateClock() {
	m.clockLost.Store(true)
}

// EstimateClock checks a local handover anchor against the same fault
// latch as the lease ledger. This operation never acquires the inventory
// lock. Normal grant expiry is evaluated separately by the caller.
func (m *Manager) EstimateClock(base, now time.Time, skew time.Duration) (time.Time, bool) {
	estimate, ok := routing.ClockEstimate(base, now, skew)
	if !ok {
		m.InvalidateClock()
	}
	if m.clockLost.Load() {
		return time.Time{}, false
	}
	return estimate, true
}

// All observations here run under the manager lock or during Open.
// Check elapsed time before any transaction that might advance the
// durable clock or expire a reservation. Only a fresh boot can restore
// confidence after a detected fault on a scheduled manager.
func (m *Manager) validClock(now time.Time) bool {
	if m.config.ClockError == 0 {
		return !m.clockLost.Load() && now.UnixMilli() >= m.last
	}
	if _, ok := m.EstimateClock(m.config.ClockBase, now, m.config.ClockError); !ok || now.UnixMilli() < m.last ||
		now.Before(m.observed) || now.Round(0).Before(m.observed.Round(0)) {
		m.InvalidateClock()
		return false
	}
	m.observed = now
	return true
}

// CheckClock gates the scheduled requester's local control operations,
// including a cached decision that needs no provider traffic. Serialize
// the observation with lease checks without advancing the database.
func (m *Manager) CheckClock(ctx context.Context) error {
	if m.config.ClockError == 0 {
		if ctx.Err() == nil && m.clockLost.Load() {
			return storage.ErrLeaseClock
		}
		return ctx.Err()
	}
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	if !m.validClock(m.config.Now()) {
		return storage.ErrLeaseClock
	}
	return nil
}

// CheckHeldCapacity samples the exact reservation without renewing it,
// charging traffic or changing durable state. Availability for a new job
// can be false precisely because this lease already holds every slot.
// The serving path still has to recheck the full transfer guard.
func (m *Manager) CheckHeldCapacity(ctx context.Context, slot Slot) error {
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	if !m.validClock(m.config.Now()) {
		return storage.ErrLeaseClock
	}
	h, ok := m.held[slot.ID]
	if !ok || m.approved[slot.ID] != slot {
		return scheduler.ErrReleased
	}
	if _, err := h.batch.Ceiling(); err != nil {
		return err
	}
	return ctx.Err()
}

// refresh verifies the durable inventory before releasing any live resources.
func (m *Manager) refresh(ctx context.Context) error {
	// A concurrent selection can advance the same clock while this call
	// waits for SQLite. Sample inside the serialized transaction so queue
	// latency cannot be mistaken for a host clock rollback.
	var nowMS int64
	rows, err := m.config.Store.HeldLeasesObserved(ctx, func() int64 {
		now := m.config.Now()
		if !m.validClock(now) {
			return 0
		}
		nowMS = now.UnixMilli()
		return nowMS
	})
	if err != nil {
		if m.config.ClockError != 0 && errors.Is(err, storage.ErrLeaseClock) {
			m.InvalidateClock()
		}
		return err
	}
	for _, row := range rows {
		e, ok := m.held[row.ID]
		if !ok || !row.Equal(e.record) {
			m.config.Capacity.Drain()
			return ErrRecovery
		}
	}
	for id, e := range m.held {
		if e.record.EndsMS <= nowMS {
			e.batch.Release()
			delete(m.held, id)
			m.config.Advertiser.VacateInstallation()
		}
	}
	if len(m.held) != len(rows) {
		m.config.Capacity.Drain()
		return ErrRecovery
	}
	m.last = nowMS
	return nil
}

func (m *Manager) Sweep(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	if err := m.refresh(ctx); err != nil {
		return err
	}
	return m.schedule()
}

// Release is a provider-local cleanup operation, unavailable as a peer RPC.
// It requires the exact receipt and never frees a new or unrelated hold.
func (m *Manager) Release(ctx context.Context, id string, receipt []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	if err := m.refresh(ctx); err != nil {
		return err
	}
	e, ok := m.held[id]
	if !ok || !bytes.Equal(receipt, e.record.Receipt) {
		return ErrDenied
	}
	var releasedAt int64
	if err := m.config.Store.ReleaseLeaseObserved(ctx, id, receipt, func() int64 {
		now := m.config.Now()
		if !m.validClock(now) {
			return 0
		}
		releasedAt = now.UnixMilli()
		return releasedAt
	}); err != nil {
		if m.config.ClockError != 0 && errors.Is(err, storage.ErrLeaseClock) {
			m.InvalidateClock()
		}
		if errors.Is(err, storage.ErrLeaseCommit) {
			m.config.Capacity.Drain()
		}
		return err
	}
	m.last = releasedAt
	delete(m.held, id)
	e.batch.Release()
	m.config.Advertiser.VacateInstallation()
	return m.schedule()
}
