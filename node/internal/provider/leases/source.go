//go:build darwin || linux

package leases

import (
	"bytes"
	"context"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/storage"
)

func (s *Source) MatchesSource(network string, id *peer.Identity) bool {
	return s != nil && s.local != nil && s.local.manager != nil &&
		s.local.manager.life.Err() == nil && id != nil &&
		s.local.manager.config.Identity == id && s.local.slot.Network == network
}

// The generic handoff preapproves identities. The foreground requester
// additionally requires a locally dialed listener from its placement lock.
func (s *Source) AllowsRecipient(key []byte, _ string) bool {
	if s == nil || len(key) != 32 {
		return false
	}
	_, ok := s.recipients[[32]byte(key)]
	return ok
}

// Source requires a hybrid local slot and a trusted list of destination
// slots. No bytes can be requested before Stage and bilateral reservation.
func (t *Transfer) Source(caller string, recipients []Slot) (*Source, error) {
	if t == nil || t.manager == nil || t.slot.Requester != t.slot.Provider ||
		len(caller) == 0 || len(caller) > 128 || len(recipients) == 0 || len(recipients) > 63 {
		return nil, ErrDenied
	}
	s := &Source{local: t, caller: caller, recipients: make(map[[32]byte]Slot)}
	used := map[uint32]bool{t.slot.Slot: true}
	ids := map[string]bool{t.slot.ID: true}
	for _, r := range recipients {
		if _, ok := s.recipients[r.Provider]; ok || r.Provider == t.slot.Provider || r.Requester != t.slot.Requester ||
			r.Deployment != t.slot.Deployment || used[r.Slot] || ids[r.ID] || !matchesRelease(r, t.release) {
			return nil, ErrDenied
		}
		used[r.Slot], ids[r.ID] = true, true
		s.recipients[r.Provider] = r
	}
	return s, nil
}

func (s *Source) Stage(ctx context.Context, data []byte) error {
	if s == nil || s.local == nil {
		return ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	v := s.local.release
	if err := s.authorized(ctx, s.local.slot); err != nil {
		return err
	}
	if err := v.CheckContent(data); err != nil {
		return err
	}
	input := bytes.Clone(data)
	err := s.local.retain(ctx, func(ctx context.Context, index uint32) ([]byte, error) {
		size, err := v.ChunkSize(index)
		if err != nil {
			return nil, err
		}
		start := index * artifacts.ChunkSize
		return input[start : start+size], ctx.Err()
	})
	if err != nil {
		return err
	}
	if err := s.authorized(ctx, s.local.slot); err != nil {
		return err
	}
	s.local.source.Store(s)
	s.local.checked.Store(true)
	return nil
}

// Check the pending deployment and countersigned acknowledgement from the
// requester's own durable journal. A receipt proves acceptance, never current
// remote health. The destination checks its own live local hold independently.
func (s *Source) authorized(ctx context.Context, r Slot) error {
	m := s.local.manager
	intent := storage.LeaseIntent{Caller: s.caller, Deployment: r.Deployment, LeaseID: r.ID, PlanDigest: s.local.release.PlanDigest()}
	proposal, receipt, err := m.config.Store.StageLease(ctx, intent, nil)
	if err != nil {
		return err
	}
	_, err = peer.VerifyLease(r, proposal, receipt, m.config.Now())
	return err
}

func (s *Source) Chunk(ctx context.Context, requester []byte, digest [32]byte, index uint32) ([]byte, error) {
	if s == nil || s.local == nil || s.local.source.Load() != s || len(requester) != 32 || s.local.slot.Release != digest {
		return nil, ErrDenied
	}
	r, ok := s.recipients[[32]byte(requester)]
	if !ok {
		return nil, ErrDenied
	}
	v := s.local.release
	size, err := v.ChunkSize(index)
	if err != nil {
		return nil, ErrDenied
	}
	if err := s.authorized(ctx, r); err != nil {
		return nil, err
	}
	if err := s.local.guard(ctx, true); err != nil {
		return nil, err
	}
	data, err := s.local.store.Read(ctx, v.Component(), v.Size())
	if err != nil {
		return nil, err
	}
	start := index * artifacts.ChunkSize
	part := data[start : start+size]
	if err := v.CheckChunk(index, part); err != nil {
		return nil, err
	}
	if err := s.local.guard(ctx, false); err != nil {
		return nil, err
	}
	if err := s.authorized(ctx, r); err != nil {
		return nil, err
	}
	now := s.local.manager.config.Now()
	if s.local.source.Load() != s || now.UnixMilli() >= min(r.EndsMS, s.local.slot.EndsMS) || v.Valid(v.Pin(), now) != nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	return bytes.Clone(part), nil
}
