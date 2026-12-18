//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage"
)

func (m *Manager) Matches(network string, id *peer.Identity, ad *provider.Advertiser) bool {
	return m != nil && m.life.Err() == nil && m.config.Network == network && m.config.Identity == id && m.config.Advertiser == ad
}

// Open restores every live allocation before the daemon exposes this manager
// to peers. Use a single manager and scheduler under the provider profile lock.
// Unverifiable recovery drains admission. A new boot must use a new scheduler.
func Open(ctx context.Context, c Config) (*Manager, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !records.ValidNetwork(c.Network) || c.Store == nil || c.Capacity == nil || c.Now == nil ||
		!c.Advertiser.Mode().CanProvide() || !c.Advertiser.Matches(c.Network, c.Identity) ||
		len(c.Approved) == 0 || len(c.Approved) > 256 || c.Advertiser.CheckSlots(c.Approved) != nil {
		return nil, ErrDenied
	}
	m := &Manager{config: c, approved: make(map[string]Slot), serial: make(chan struct{}, 1), held: make(map[string]held)}
	m.config.Approved = nil
	pub := c.Identity.Public()
	pin, err := c.Store.PeerPin(ctx)
	if err != nil || len(pin) != 32 || !bytes.Equal(pin, pub) {
		return nil, errors.Join(ErrDenied, err)
	}
	for _, s := range c.Approved {
		if !s.Valid() || s.Network != c.Network || !bytes.Equal(pub, s.Provider[:]) ||
			s.Requester == s.Provider && c.Advertiser.Mode() != provider.Hybrid {
			return nil, ErrDenied
		}
		for _, p := range m.approved {
			if p.ID == s.ID || p.Requester == s.Requester && p.Job == s.Job ||
				p.Agent == s.Agent && p.Slot == s.Slot && (p.Generation == s.Generation || p.StartsMS < s.EndsMS && p.EndsMS > s.StartsMS) {
				return nil, ErrDenied
			}
		}
		m.approved[s.ID] = s
	}
	m.life, m.end = context.WithCancel(context.Background())
	now := c.Now()
	if c.ClockError < 0 || c.ClockError > 24*time.Hour || (c.ClockError == 0) != c.ClockBase.IsZero() || !m.validClock(now) {
		m.end()
		return nil, storage.ErrLeaseClock
	}
	rows, err := c.Store.HeldLeases(ctx, now.UnixMilli())
	if err == nil {
		for _, row := range rows {
			if err = m.restore(ctx, row, now); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.Capacity.Drain()
		_ = m.Close()
		return nil, errors.Join(ErrRecovery, err)
	}
	m.last = now.UnixMilli()
	m.serial <- struct{}{}
	err = m.schedule()
	m.leave()
	if err != nil {
		_ = m.Close()
		return nil, err
	}
	return m, nil
}

func makeRecord(s Slot, proposal, receipt []byte, hash [32]byte, at int64) storage.LeaseRecord {
	return storage.LeaseRecord{ID: s.ID, Network: s.Network, Deployment: s.Deployment, Job: s.Job,
		Agent: s.Agent, Provider: s.Provider, Requester: s.Requester, OfferHash: hash, Slot: s.Slot, Generation: s.Generation,
		StartsMS: s.StartsMS, EndsMS: s.EndsMS, AcceptedMS: at, Proposal: proposal, Receipt: receipt,
		Reserved: settings.Limits{MaxJobs: s.Limits.ParallelEvents, MemoryBytes: s.WorkerMemoryBytes * uint64(s.Limits.ParallelEvents),
			StorageBytes: s.StorageBytes, TrafficBytesPerSecond: s.TrafficBytesPerSecond}}
}

func (m *Manager) reserve(ctx context.Context, s Slot, o provider.Offer) (*scheduler.Batch, error) {
	if err := m.config.Advertiser.CheckAdmission(ctx, m.config.Capacity, o); err != nil {
		return nil, err
	}
	jobs := make([]scheduler.Job, s.Limits.ParallelEvents)
	key := sha256.Sum256([]byte(s.ID))
	for i := range jobs {
		jobs[i] = scheduler.Job{ID: fmt.Sprintf("lease-%x-%d", key, i), MemoryBytes: s.WorkerMemoryBytes}
	}
	// The lease holds one retained artifact and one shared traffic budget.
	jobs[0].StorageBytes = s.StorageBytes
	jobs[0].TrafficBytesPerSecond = s.TrafficBytesPerSecond
	return m.config.Capacity.ReserveBatchWithHeadroom(m.life, jobs, m.config.Advertiser.LeaseHeadroom())
}

func (m *Manager) restore(ctx context.Context, row storage.LeaseRecord, now time.Time) error {
	s, ok := m.approved[row.ID]
	if !ok {
		return ErrDenied
	}
	ack, err := peer.VerifyLease(s, row.Proposal, row.Receipt, now)
	if err != nil {
		return err
	}
	req, err := peer.OpenLeaseRequest(row.Proposal, s.Requester[:])
	if err != nil || !row.Equal(makeRecord(s, row.Proposal, row.Receipt, req.OfferHash, ack.AcceptedMS)) {
		return ErrRecovery
	}
	o, err := req.VerifyAt(s, time.UnixMilli(ack.AcceptedMS))
	if err != nil {
		return err
	}
	unlock, err := m.config.Advertiser.GuardInstallation()
	if err != nil {
		return err
	}
	defer unlock()
	batch, err := m.reserve(ctx, s, o)
	if err != nil {
		return err
	}
	if err := m.config.Advertiser.RecheckInstallation(ctx); err != nil {
		batch.Release()
		return err
	}
	m.config.Advertiser.OccupyInstallation()
	m.held[s.ID] = held{row, batch}
	return nil
}

func (m *Manager) enter(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.life.Done():
		return ErrClosed
	case m.serial <- struct{}{}:
	}
	if m.life.Err() != nil {
		m.leave()
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		m.leave()
		return err
	}
	return nil
}

func (m *Manager) leave() { <-m.serial }

// Reserve answers an authenticated peer or the colocated hybrid requester.
// An exact duplicate returns the original receipt without reacquiring slots.
// No uncommitted provider signature can leave this operation.
func (m *Manager) Reserve(ctx context.Context, requester ed25519.PublicKey, raw []byte) ([]byte, error) {
	return m.reserveProposal(ctx, requester, raw, false)
}

// ReserveStandby is the provider's explicit handover admission path. Only
// an exact retry of a pre-cutover receipt may succeed after the cutover.
func (m *Manager) ReserveStandby(ctx context.Context, requester ed25519.PublicKey, raw []byte) ([]byte, error) {
	return m.reserveProposal(ctx, requester, raw, true)
}

func (m *Manager) reserveProposal(ctx context.Context, requester ed25519.PublicKey, raw []byte, standby bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(raw) > peer.MaxProposalBytes {
		return nil, ErrDenied
	}
	proposal := bytes.Clone(raw)
	req, err := peer.OpenLeaseRequest(proposal, requester)
	if err != nil {
		return nil, ErrDenied
	}
	s, ok := m.approved[req.Slot.ID]
	if !ok || s != req.Slot {
		return nil, ErrDenied
	}
	if standby && (s.Network != "research" || s.Slot != 1 || s.Provider == s.Requester) {
		return nil, ErrDenied
	}
	if err := m.enter(ctx); err != nil {
		return nil, err
	}
	defer m.leave()
	if err := m.refresh(ctx); err != nil {
		return nil, err
	}
	now := time.UnixMilli(m.last)
	if prior, ok := m.held[s.ID]; ok {
		if standby && prior.record.AcceptedMS >= s.StartsMS {
			return nil, ErrDenied
		}
		if !bytes.Equal(proposal, prior.record.Proposal) {
			return nil, storage.ErrLeaseConflict
		}
		return bytes.Clone(prior.record.Receipt), nil
	}
	if standby && now.UnixMilli() >= s.StartsMS {
		return nil, ErrDenied
	}
	o, err := req.VerifyAt(s, now)
	if err != nil {
		return nil, err
	}
	unlock, err := m.config.Advertiser.GuardInstallation()
	if err != nil {
		return nil, err
	}
	defer unlock()
	batch, err := m.reserve(ctx, s, o)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			batch.Release()
		}
	}()
	accepted := m.config.Now()
	if !m.validClock(accepted) {
		return nil, storage.ErrLeaseClock
	}
	if standby && accepted.UnixMilli() >= s.StartsMS {
		return nil, ErrDenied
	}
	receipt, err := m.config.Identity.AcceptLease(s, proposal, accepted)
	if err != nil {
		return nil, err
	}
	limits, err := batch.Ceiling()
	if err != nil {
		return nil, err
	}
	row := makeRecord(s, proposal, receipt, req.OfferHash, accepted.UnixMilli())
	if err := m.config.Advertiser.RecheckInstallation(ctx); err != nil {
		return nil, err
	}
	if err := m.config.Store.HoldLease(ctx, row, limits); err != nil {
		if m.config.ClockError != 0 && errors.Is(err, storage.ErrLeaseClock) {
			m.InvalidateClock()
		}
		if errors.Is(err, storage.ErrLeaseCommit) {
			m.config.Capacity.Drain()
		}
		return nil, err
	}
	keep = true
	m.config.Advertiser.OccupyInstallation()
	m.last = accepted.UnixMilli()
	m.held[s.ID] = held{row, batch}
	if err := m.schedule(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return bytes.Clone(receipt), nil
}
