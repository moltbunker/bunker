//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"errors"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime"
)

// Charge a full request and the largest allowed reply, even for the short
// final chunk. The transport separately bounds concurrent streams and frames.
const chunkExchange = 68 + 70 + artifacts.ChunkSize

func matchesRelease(s Slot, v release.Verified) bool {
	p := v.Pin()
	return s.Valid() && s.Network == p.Network && s.Agent == p.Agent && s.Generation == p.Generation &&
		s.Release == p.Digest && s.Limits == v.Limits() && s.StorageBytes >= uint64(v.Size()) &&
		s.StartsMS >= v.Issued()*1000 && s.EndsMS <= v.Expires()*1000
}

func (m *Manager) Transfer(slot Slot, v release.Verified, store *artifacts.Store, validator *runtime.PaperValidator) (*Transfer, error) {
	if m == nil || m.life.Err() != nil || store == nil || !m.config.Advertiser.AllowsValidator(validator) || m.approved[slot.ID] != slot ||
		!matchesRelease(slot, v) || v.Valid(v.Pin(), m.config.Now()) != nil {
		return nil, ErrDenied
	}
	return &Transfer{manager: m, slot: slot, release: v, store: store, validator: validator}, nil
}

// Recheck the live local hold, including the durable clock and inventory.
// Never hold the lease manager lock across a network call or guest validation.
func (t *Transfer) guard(parent context.Context, charge bool) error {
	if t == nil || t.manager == nil {
		return ErrDenied
	}
	m := t.manager
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	if err := m.enter(ctx); err != nil {
		return err
	}
	defer m.leave()
	if err := m.refresh(ctx); err != nil {
		return err
	}
	h, ok := m.held[t.slot.ID]
	if !ok || m.approved[t.slot.ID] != t.slot {
		return ErrDenied
	}
	if err := m.config.Store.CheckRelease(ctx, t.release.Pin()); err != nil {
		return err
	}
	if _, err := h.batch.Ceiling(); err != nil {
		return err
	}
	now := m.config.Now()
	if !m.validClock(now) || now.UnixMilli() >= t.slot.EndsMS || t.release.Valid(t.release.Pin(), now) != nil {
		return ErrDenied
	}
	if charge {
		return h.batch.ConsumeTraffic(ctx, chunkExchange)
	}
	return ctx.Err()
}

// retain independently validates even a complete local cache hit. Publication
// only makes immutable bytes readable. It grants no right to execute or serve.
func (t *Transfer) retain(parent context.Context, fetch func(context.Context, uint32) ([]byte, error)) error {
	if t == nil || t.manager == nil {
		return ErrDenied
	}
	// Bound both chunk fetches and the isolated validator, including cache
	// hits. The final guard still verifies the durable hold and release head.
	v := t.release
	ctx, cancel := context.WithDeadline(parent, time.UnixMilli(min(t.slot.EndsMS, v.Expires()*1000)))
	defer cancel()
	stop := context.AfterFunc(t.manager.life, cancel)
	defer stop()
	if err := t.guard(ctx, false); err != nil {
		return err
	}
	if err := t.validator.CheckCapacity(t.manager.config.Capacity, t.slot.WorkerMemoryBytes); err != nil {
		return err
	}
	_, err := t.store.Fetch(ctx, v.Component(), v.Size(), v.Chunks(), fetch, func(ctx context.Context, data []byte) error {
		if err := t.guard(ctx, false); err != nil {
			return err
		}
		if err := v.CheckContent(data); err != nil {
			return t.reject(ctx, err)
		}
		if err := t.validator.Check(ctx, data, v.Component()); err != nil {
			if ctx.Err() == nil && (errors.Is(err, runtime.ErrExecutable) || errors.Is(err, runtime.ErrIsolation) ||
				errors.Is(err, runtime.ErrProtocol) || errors.Is(err, runtime.ErrOutput) ||
				errors.Is(err, runtime.ErrWorker) || errors.Is(err, runtime.ErrQuarantine) ||
				errors.Is(err, runtime.ErrWatchdog) || errors.Is(err, runtime.ErrMemory)) {
				return t.reject(ctx, err)
			}
			return err
		}
		return t.guard(ctx, false)
	})
	if err != nil {
		return err
	}
	return t.guard(ctx, false)
}

// Release the exact local hold on terminal validation failure. Transport
// errors, cancellation and transient capacity failures remain resumable.
func (t *Transfer) reject(parent context.Context, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 3*time.Second)
	defer cancel()
	m := t.manager
	if err := m.enter(ctx); err != nil {
		return errors.Join(cause, err)
	}
	receipt := m.held[t.slot.ID].record.Receipt
	m.leave()
	return errors.Join(cause, m.Release(ctx, t.slot.ID, receipt))
}

// Retain uses the authenticated connection on which the requester contacted
// this provider. A lost connection requires explicit reconnection by that peer.
func (t *Transfer) Retain(ctx context.Context, h *p2p.Host) error {
	if t == nil || t.manager == nil || h == nil || h.NetworkID() != t.slot.Network ||
		t.slot.Provider == t.slot.Requester || (t.slot.Network == "research" && t.slot.Slot == 1) || !bytes.Equal(h.Contact().PublicKey, t.slot.Provider[:]) {
		return ErrDenied
	}
	err := t.retain(ctx, func(ctx context.Context, i uint32) ([]byte, error) {
		if err := t.guard(ctx, true); err != nil {
			return nil, err
		}
		part, err := h.FetchChunkOnInbound(ctx, t.slot.Requester[:], t.slot.Release, i)
		if err != nil {
			return nil, err
		}
		if err := t.release.CheckChunk(i, part); err != nil {
			return nil, err
		}
		if err := t.guard(ctx, false); err != nil {
			return nil, err
		}
		return part, nil
	})
	if err == nil {
		t.checked.Store(true)
	}
	return err
}
