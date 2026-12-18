//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/routing"
)

// Resume is a local startup operation for a previously activated remote
// replica. Supply the newly bound listener's contact and a fresh Transfer.
// The provider must already hold the original receipt, both durable heads
// and the complete component. No peer can initiate this operation.
func (s *Serving) Resume(parent context.Context, t *Transfer, g routing.Grant, member routing.Member, local p2p.Contact) error {
	return s.startCached(parent, t, g, member, local, requireActivation, nil, time.Time{})
}

// ResumeRequester keeps the paired author, locked selection, all receipts
// and exact approval as prerequisites for serving. No artifact source or
// fresh reservation endpoint is installed during this recovery.
func (s *Serving) ResumeRequester(ctx context.Context, t *Transfer, g routing.Grant, member routing.Member, local p2p.Contact, selection [32]byte, approval []byte) error {
	if selection == [32]byte{} || len(approval) == 0 || len(approval) > routing.MaxEnvelope {
		return ErrDenied
	}
	checkpoint := &requesterCheckpoint{selection: selection, approval: bytes.Clone(approval)}
	return s.startCached(ctx, t, g, member, local, requireActivation, checkpoint, time.Time{})
}

func (s *Serving) startCached(parent context.Context, t *Transfer, g routing.Grant, member routing.Member, local p2p.Contact, decision startupDecision, requester *requesterCheckpoint, anchor time.Time) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if s == nil || s.manager == nil || s.runner == nil || t == nil || t.manager != s.manager ||
		t.store == nil || t.slot != s.slot || member.Slot != s.slot || s.slot.Network != "research" ||
		t.release.Pin() != g.Release() || !t.release.CanStart() || !matchesRelease(s.slot, t.release) {
		return ErrDenied
	}
	m := s.manager
	ad := m.config.Advertiser
	probe := s.runner.Probe()
	if requester != nil {
		if decision != requireActivation || ad.Mode() != provider.Hybrid || s.slot.Slot != 1 || s.slot.Provider != s.slot.Requester {
			return ErrDenied
		}
	} else if ad.Mode() != provider.ProviderOnly || s.slot.Provider == s.slot.Requester {
		return ErrDenied
	}
	if requester == nil && s.slot.Slot != 2 && s.slot.Slot != 3 {
		members := g.Members()
		if decision != requireActivation || s.slot.Slot != 1 || len(members) != 4 || members[3] != member || !t.standby.TryLock() {
			return ErrDenied
		}
		defer t.standby.Unlock()
	}
	if !ad.Matches(s.slot.Network, m.config.Identity) ||
		!ad.AllowsProbe(probe) || !ad.AllowsValidator(t.validator) ||
		!bytes.Equal(m.config.Identity.Public(), s.slot.Provider[:]) ||
		!bytes.Equal(local.PublicKey, s.slot.Provider[:]) || g.Check(member, m.config.Now()) != nil {
		return ErrDenied
	}
	endpoint, err := p2p.ReadinessEndpoint(s.slot.Network, local)
	if err != nil || endpoint != member.Endpoint {
		return ErrDenied
	}

	if t.checked.Load() || s.current.Load() != nil {
		return ErrDenied
	}
	v := t.release
	end := min(g.ExpiresMS(), s.slot.EndsMS, v.Expires()*1000)
	ctx, cancel := context.WithDeadline(parent, time.UnixMilli(end).Add(-g.Uncertainty()))
	defer cancel()
	stop := context.AfterFunc(m.life, cancel)
	defer stop()
	if anchor.IsZero() && len(g.Members()) == 4 {
		anchor = m.config.Now()
	}
	candidate := &activePaper{transfer: t, grant: g, member: member, requester: requester, anchor: anchor}
	if err := candidate.checkStartup(ctx, decision); err != nil {
		return err
	}
	// A partial download cannot become a committed object through recovery.
	if _, err := t.store.ReadRetained(ctx, v.Component(), v.Size()); err != nil {
		return err
	}
	if err := t.retain(ctx, func(context.Context, uint32) ([]byte, error) {
		return nil, ErrDenied
	}); err != nil {
		return err
	}
	data, err := t.store.ReadRetained(ctx, v.Component(), v.Size())
	if err != nil {
		return err
	}
	if err := candidate.checkStartup(ctx, decision); err != nil {
		return err
	}
	// The fixed local query checks the expected answer on the same runner.
	// It produces no network readiness challenge, receipt or signature.
	run, finish := context.WithTimeout(ctx, 10*time.Second)
	defer finish()
	if _, err := probe.Check(run, m.config.Capacity, v, data); err != nil {
		return err
	}
	if _, err := t.store.ReadRetained(run, v.Component(), v.Size()); err != nil {
		return err
	}
	return s.commitStartup(run, candidate, decision)
}
