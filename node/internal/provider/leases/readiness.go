//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
)

// ApproveProbe is available only to the local operator. The caller must
// independently approve this exact public query, destination and worker.
func (m *Manager) ApproveProbe(slot Slot, runner *runtime.PaperProbe) (*Readiness, error) {
	if m == nil || m.life.Err() != nil || !m.config.Advertiser.AllowsProbe(runner) || !slot.Valid() || m.approved[slot.ID] != slot {
		return nil, ErrDenied
	}
	return &Readiness{manager: m, slot: slot, runner: runner, proofGate: proofGate{seen: make(map[[32]byte]int64)}}, nil
}

func (r *Readiness) MatchesReadiness(network string, id *peer.Identity) bool {
	return r != nil && r.manager != nil && r.manager.life.Err() == nil && id != nil &&
		id == r.manager.config.Identity && network == r.slot.Network
}

// Attach only validated bytes for this hold. On restart or store replacement
// a new Transfer has to pass the entire validator, even for cached content.
func (r *Readiness) Attach(ctx context.Context, t *Transfer) error {
	if r == nil || t == nil || t.manager == nil || r.manager != t.manager || r.slot != t.slot ||
		!t.checked.Load() || !r.gate.TryLock() {
		return ErrDenied
	}
	defer r.gate.Unlock()
	if err := t.probeAllowed(ctx); err != nil {
		return err
	}
	r.transfer = t
	r.candidate = nil
	return nil
}

// A hybrid requester can check cancellation in its own durable journal.
// Remote providers do not share that journal or infer an activation.
func (t *Transfer) probeAllowed(ctx context.Context) error {
	if err := t.guard(ctx, false); err != nil {
		return err
	}
	if t.slot.Provider == t.slot.Requester {
		s := t.source.Load()
		if s == nil {
			return ErrDenied
		}
		return s.authorized(ctx, t.slot)
	}
	return nil
}

func (r *proofGate) matches(p peer.Probe) bool {
	return r.transfer != nil && r.transfer.manager != nil && r.transfer.slot == p.Slot &&
		p.IssuedMS >= p.Slot.StartsMS && p.IssuedMS <= math.MaxInt64-15000 &&
		p.Challenge != ([32]byte{}) && p.Endpoint != ([32]byte{}) && p.Receipt != ([32]byte{})
}

// Always recheck the durable authority and the current receipt together.
// No host lock spans a worker invocation.
func (r *proofGate) check(ctx context.Context, p peer.Probe, charge bool) error {
	if !r.matches(p) {
		return ErrDenied
	}
	if err := r.transfer.probeAllowed(ctx); err != nil {
		return err
	}
	return r.receipt(ctx, p, charge)
}

func (r *proofGate) receipt(ctx context.Context, p peer.Probe, charge bool) error {
	m := r.transfer.manager
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	h, ok := m.held[p.Slot.ID]
	now := m.config.Now().UnixMilli()
	if !ok || sha256.Sum256(h.record.Receipt) != p.Receipt || p.IssuedMS < h.record.AcceptedMS ||
		now < m.last || now < p.IssuedMS || now >= min(p.Slot.EndsMS, p.IssuedMS+15000) {
		return ErrDenied
	}
	if charge {
		if now >= p.IssuedMS+10000 {
			return ErrDenied
		}
		// Includes both nonce fields, the full request and candidate.
		return h.batch.ConsumeTraffic(ctx, 4096+128+max(peer.MaxReadinessBytes, peer.MaxRetentionBytes))
	}
	return ctx.Err()
}

func (r *proofGate) consume(ctx context.Context, p peer.Probe) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !r.matches(p) || r.seen == nil {
		return ErrDenied
	}
	// Both protocols hold their own gate throughout consume. Drop replays
	// and bursts before even entering the manager. Neither extends a cooldown.
	now := r.transfer.manager.config.Now().UnixMilli()
	last := max(r.attempted, r.last)
	if now < p.IssuedMS || now >= min(p.Slot.EndsMS, p.IssuedMS+10000) ||
		last != 0 && now-last < 1000 {
		return ErrDenied
	}
	for challenge, until := range r.seen {
		if now >= until {
			delete(r.seen, challenge)
		}
	}
	if _, used := r.seen[p.Challenge]; used || len(r.seen) >= 16 {
		return ErrDenied
	}
	// Failed attempts consume the same one-second interval. A wrong receipt
	// never needs a SQLite clock update or inventory read. A matching cached
	// receipt is only a prefilter and cannot authorize traffic or signing.
	r.attempted = now
	if err := r.receipt(ctx, p, false); err != nil {
		return err
	}
	if err := r.check(ctx, p, true); err != nil {
		return err
	}
	r.seen[p.Challenge] = p.IssuedMS + 15000
	r.last = max(now, r.transfer.manager.config.Now().UnixMilli())
	return nil
}

// ProbeReady is called only by the authenticated readiness transport. A
// fresh challenge derived from both stream nonces prevents replay even on
// reboot. Consume it before launch, including when a worker fails.
func (r *Readiness) ProbeReady(parent context.Context, requester []byte, p peer.Probe) ([]byte, error) {
	if r == nil || r.manager == nil || !bytes.Equal(requester, r.slot.Requester[:]) || !r.gate.TryLock() {
		return nil, ErrDenied
	}
	defer r.gate.Unlock()
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(r.manager.life, cancel)
	defer stop()
	if err := r.consume(ctx, p); err != nil {
		return nil, err
	}
	r.candidate = nil
	t := r.transfer
	v := t.release
	data, err := t.store.Read(ctx, v.Component(), v.Size())
	if err != nil {
		return nil, err
	}
	if err := v.CheckContent(data); err != nil {
		return nil, err
	}
	if err := r.check(ctx, p, false); err != nil {
		return nil, err
	}
	remaining := min(p.IssuedMS+10000, p.Slot.EndsMS) - r.manager.config.Now().UnixMilli()
	if remaining <= 0 || remaining > 10000 {
		return nil, ErrDenied
	}
	run, finish := context.WithTimeout(ctx, time.Duration(remaining)*time.Millisecond)
	defer finish()
	reply, err := r.runner.Check(run, r.manager.config.Capacity, v, data)
	if err != nil {
		if run.Err() != nil || errors.Is(err, paper.ErrBusy) || errors.Is(err, runtime.ErrPressure) ||
			errors.Is(err, scheduler.ErrCapacity) || errors.Is(err, scheduler.ErrPaused) || errors.Is(err, scheduler.ErrSample) {
			return nil, err
		}
		return nil, t.reject(ctx, err)
	}
	if err := r.check(run, p, false); err != nil {
		return nil, err
	}
	if err := r.seal(run, p); err != nil {
		return nil, err
	}
	raw, err := r.manager.config.Identity.SignReadiness(p, reply, r.manager.config.Now())
	if err != nil {
		return nil, err
	}
	if err := r.check(run, p, false); err != nil {
		return nil, err
	}
	r.probe, r.candidate = p, bytes.Clone(raw)
	return raw, nil
}

// Candidate returns only the latest local, unexpired probe claim. This is
// private staging evidence and never an active endpoint or public route.
func (r *Readiness) Candidate(ctx context.Context, p peer.Probe) ([]byte, error) {
	if r == nil || !r.gate.TryLock() {
		return nil, ErrDenied
	}
	defer r.gate.Unlock()
	if len(r.candidate) == 0 || r.probe != p {
		return nil, ErrDenied
	}
	v := r.transfer.release
	if _, err := r.transfer.store.Read(ctx, v.Component(), v.Size()); err != nil {
		return nil, err
	}
	if err := r.check(ctx, p, false); err != nil {
		return nil, err
	}
	if _, err := peer.VerifyReadiness(p, r.candidate, r.manager.config.Now()); err != nil {
		return nil, err
	}
	return bytes.Clone(r.candidate), nil
}
