package main

import (
	"bytes"
	"context"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider/leases"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
)

type resumedProvider struct {
	*providerSession
	*leases.Serving
	member    routing.Member
	activate  bool
	life      context.Context
	anchor    time.Time
	published atomic.Bool
	capacity  *scheduler.Scheduler
	recovery  *standbyAvailability
}

func (s *resumedProvider) QueryPaper(ctx context.Context, requester []byte, req p2p.PaperRequest) ([]byte, error) {
	if !s.published.Load() || !s.enter() {
		return nil, leases.ErrDenied
	}
	defer s.leave()
	return s.Serving.QueryPaper(ctx, requester, req)
}
func (s *resumedProvider) LookupPaper(ctx context.Context, requester []byte, key p2p.PaperKey) (p2p.PaperListing, error) {
	if !s.published.Load() || !s.enter() {
		return p2p.PaperListing{}, leases.ErrDenied
	}
	defer s.leave()
	return s.Serving.LookupPaper(ctx, requester, key)
}

// Reopen just the identified slot. The approval files supply
// the signed schedule, while the independent local checkpoint must predate
// this boot. First activation also requires the explicit lease ID.
// Neither operation can enroll a release or create a lease.
func (r *resumeInput) prepare(lifetime, ctx context.Context, dir string, id *peer.Identity, db *storage.Store, capacity *scheduler.Scheduler, cfg *p2p.Config, activate string) (*resumedProvider, error) {
	pin := r.release.Pin()
	local := p2p.Contact{PublicKey: id.Public(), Addrs: cfg.Listen}
	endpoint, err := p2p.ReadinessEndpoint(cfg.Network, local)
	if err != nil || cfg.Network != "research" || db.CheckRelease(ctx, pin) != nil {
		return nil, errResumeProvider
	}
	var member routing.Member
	hybrid := r.selection != [32]byte{}
	members := r.grant.Members()
	for _, m := range members {
		if (m.Slot.Requester == m.Slot.Provider) == hybrid && bytes.Equal(local.PublicKey, m.Slot.Provider[:]) && endpoint == m.Endpoint {
			member = m
		}
	}
	anchor := time.Now()
	if member == (routing.Member{}) || r.standby != (len(members) == 4 && members[3] == member) ||
		r.supply && (len(members) != 4 || member != members[1] && member != members[2]) {
		return nil, errResumeProvider
	}
	if r.standby {
		if r.grant.CheckPrefetch(members[1], member, anchor) != nil ||
			!time.UnixMilli(member.Slot.StartsMS).Add(r.grant.Uncertainty()).Before(time.UnixMilli(r.grant.ExpiresMS()).Add(-r.grant.Uncertainty())) {
			return nil, errResumeProvider
		}
	} else if r.grant.Check(member, anchor) != nil {
		return nil, errResumeProvider
	}
	slot := member.Slot
	if hybrid {
		_, _, digest, signed, err := committedSelection(ctx, db, slot.Deployment, r.selection, r.release, r.grant.Uncertainty())
		if activate != "" || err != nil || digest != r.grant.Digest() || !bytes.Equal(signed, r.listing.Activation) {
			return nil, errResumeProvider
		}
	} else if activate != "" {
		if slot.ID != activate || db.CheckActivationCandidate(ctx, pin, r.grant.Digest()) != nil {
			return nil, errResumeProvider
		}
	} else if db.CheckActivation(ctx, pin, r.grant.Digest()) != nil {
		return nil, errResumeProvider
	}
	session, err := openPaperLease(ctx, dir, id, db, capacity, slot, r.release, r.worker, r.validator, false, r.grant.Uncertainty())
	if err != nil {
		return nil, err
	}
	service, err := session.manager.ApproveServing(slot, session.replica)
	if err != nil {
		_ = session.shutdown(ctx)
		return nil, errResumeProvider
	}
	s := &resumedProvider{providerSession: session, Serving: service, member: member, activate: activate != ""}
	// Only an explicitly authorized full-window replica can supply D.
	if r.supply {
		cfg.Artifacts = s
	}
	if r.standby {
		s.anchor = anchor
		s.capacity = capacity
		s.recovery = newStandbyAvailability(r, session.manager)
		s.life, session.stop = context.WithDeadline(lifetime, time.UnixMilli(r.grant.ExpiresMS()).Add(-r.grant.Uncertainty()))
	}
	cfg.Advertiser, cfg.Paper, cfg.Directory = session.ad, s, s
	return s, nil
}

func (s *resumedProvider) restore(ctx context.Context, r *resumeInput, h *p2p.Host) error {
	if r.standby {
		if !s.standbyValid(r.grant) {
			return errResumeProvider
		}
		if len(r.sources) == 0 {
			if _, err := s.cache.ReadRetained(ctx, r.release.Component(), r.release.Size()); err != nil {
				return errResumeProvider
			}
			if !s.recovery.verified(s.anchor) {
				return errResumeProvider
			}
		}
		if s.activate && s.transfer.AuthorizeStandby(ctx, h, r.grant) != nil {
			return errResumeProvider
		}
		return ctx.Err()
	}
	var err error
	switch {
	case r.selection != [32]byte{}:
		err = s.ResumeRequester(ctx, s.transfer, r.grant, s.member, h.Contact(), r.selection, r.listing.Activation)
	case s.activate:
		err = s.ActivateStaged(ctx, s.transfer, r.grant, s.member, h.Contact())
	default:
		err = s.Resume(ctx, s.transfer, r.grant, s.member, h.Contact())
	}
	if err != nil {
		return errResumeProvider
	}
	if err := s.PublishListing(ctx, r.listing); err != nil {
		return errResumeProvider
	}
	s.published.Store(true)
	return ctx.Err()
}
