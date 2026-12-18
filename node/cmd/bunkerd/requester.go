package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/placement"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/provider/leases"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
)

// A pending selection does not authorize dials. Only the authenticated CLI
// can start a reservation, including resumption after a crash. This mode has
// no public directory, serving handler or owner signing key.
type requesterSession struct {
	*providerSession
	*requesterInput
	life      context.Context
	db        *storage.Store
	members   []routing.SelectionMember
	source    atomic.Pointer[leases.Source]
	reserved  atomic.Bool
	readiness *leases.Readiness
	// Only serialized placement calls replace this immutable transcript.
	// Concurrent local status reads can observe it until its first expiry.
	review atomic.Pointer[requesterReview]
}

func (in *requesterInput) prepare(lifetime, ctx context.Context, dir string, id *peer.Identity, db *storage.Store, capacity *scheduler.Scheduler, cfg *p2p.Config) (*requesterSession, error) {
	var members []routing.SelectionMember
	var err error
	confirmOnly := false
	if len(in.contacts) == 4 {
		var selected [4]routing.SelectionMember
		selected, err = db.LoadHandover(ctx, in.deployment, in.digest, in.release)
		confirmOnly = err != nil
		if confirmOnly {
			_, selected, _, _, err = db.LoadCommittedHandover(ctx, in.deployment, in.digest, in.release, in.skew)
		}
		members = selected[:]
	} else if len(in.contacts) == 3 {
		var selected [3]routing.SelectionMember
		selected, err = db.LoadPlacement(ctx, in.deployment, in.digest, in.release)
		confirmOnly = err != nil
		if confirmOnly {
			// A lost commit reply can be recovered after restart. A separate
			// operator decision is required to enable any application traffic.
			_, selected, _, _, err = db.LoadCommittedPlacement(ctx, in.deployment, in.digest, in.release)
		}
		members = selected[:]
	} else {
		return nil, errRequester
	}
	in.contacts[0].PublicKey = id.Public()
	if err != nil || !in.matches(in.contacts[0], members) {
		return nil, errRequester
	}
	if len(members) == 4 && !usableStandby(members, in.skew) {
		return nil, errRequester
	}
	local := members[0].Slot
	if !time.Now().Add(in.skew).Before(time.UnixMilli(local.EndsMS)) {
		return nil, errRequester
	}
	session, err := openPaperLease(ctx, dir, id, db, capacity, local, in.release, in.worker, in.validator, !confirmOnly, in.skew)
	if err != nil {
		return nil, err
	}
	life, stop := context.WithDeadline(lifetime, time.UnixMilli(local.EndsMS).Add(-in.skew))
	session.stop = stop
	s := &requesterSession{providerSession: session, requesterInput: in, life: life, db: db, members: members}
	cfg.Advertiser = session.ad
	if !confirmOnly {
		s.readiness, err = session.manager.ApproveProbe(local, session.replica.Probe())
		if err != nil {
			_ = session.shutdown(ctx)
			return nil, errRequester
		}
		cfg.Leases, cfg.Artifacts, cfg.Readiness = s, s, s
	}
	return s, nil
}

func (s *requesterSession) Matches(network string, id *peer.Identity, ad *provider.Advertiser) bool {
	return s.manager.Matches(network, id, ad)
}
func (s *requesterSession) MatchesSource(network string, id *peer.Identity) bool {
	return s.manager.Matches(network, id, s.ad)
}

func (s *requesterSession) AllowsRecipient(key []byte, dialed string) bool {
	// Even an invited standby has no grant to fetch from A.
	if len(s.contacts) < 3 {
		return false
	}
	for _, c := range s.contacts[1:3] {
		if dialed != "" && bytes.Equal(key, c.PublicKey) && slices.Contains(c.Addrs, dialed) {
			return true
		}
	}
	return false
}

// Host.RequestLease uses this same manager for slot 1 without dialing.
// Neither of the other invited public keys is a local requester.
func (s *requesterSession) Reserve(ctx context.Context, key ed25519.PublicKey, proposal []byte) ([]byte, error) {
	if !bytes.Equal(key, s.members[0].Slot.Requester[:]) || s.life.Err() != nil || !s.enter() {
		return nil, leases.ErrDenied
	}
	defer s.leave()
	return s.manager.Reserve(ctx, key, proposal)
}

func (s *requesterSession) Chunk(ctx context.Context, key []byte, digest [32]byte, index uint32) ([]byte, error) {
	src := s.source.Load()
	if src == nil || s.life.Err() != nil || !s.enter() {
		return nil, leases.ErrDenied
	}
	defer s.leave()
	return src.Chunk(ctx, key, digest, index)
}

// All requester operations use the original boot selection. Validate the
// clock on both sides of any journal check that can advance its floor.
func (s *requesterSession) checkPlacement(ctx context.Context, caller string) error {
	if err := s.manager.CheckClock(ctx); err != nil {
		return err
	}
	if err := s.db.CheckPlacement(ctx, caller, s.deployment, s.digest, s.release); err != nil {
		return err
	}
	return s.manager.CheckClock(ctx)
}

func (s *requesterSession) reserveMember(ctx context.Context, h *p2p.Host, caller string, i int) ([]byte, error) {
	m, c := s.members[i], s.contacts[i]
	slot := m.Slot
	k := storage.LeaseIntent{Caller: caller, Deployment: s.deployment, LeaseID: slot.ID, PlanDigest: s.release.PlanDigest(), Endpoint: m.Endpoint}
	if err := s.checkPlacement(ctx, caller); err != nil {
		return nil, err
	}
	if i > 0 {
		// The authorized reservation may be an initial offer, an uncertain
		// submission or a confirmed receipt. Wait before any of the three
		// paths and recheck authority after waiting, outside the transfer budget.
		if err := h.AwaitLeaseDial(ctx, c, slot); err != nil {
			return nil, err
		}
		if err := s.checkPlacement(ctx, caller); err != nil {
			return nil, err
		}
	}
	proposal, receipt, err := s.db.StageLease(ctx, k, nil)
	if clockErr := s.manager.CheckClock(ctx); clockErr != nil {
		return nil, clockErr
	}
	// A wait for a dial or the journal can consume the remaining window.
	// A stored acceptance can still be reconciled for a prepared schedule.
	if len(s.members) == 4 && (errors.Is(err, storage.ErrProposalMissing) || err == nil && len(receipt) == 0) {
		if !s.canIssue(time.Now()) {
			return nil, errRequester
		}
		// Further SQLite or network waits share the last permissible
		// issue deadline. Cancellation cannot recall a sent proposal.
		var cancel context.CancelFunc
		ctx, cancel = s.issueContext(ctx)
		defer cancel()
	}
	authorized := false
	beforeSubmit := func(call context.Context) error {
		if err := s.checkPlacement(call, caller); err != nil {
			return err
		}
		if !s.canIssue(time.Now()) {
			return errRequester
		}
		if err := call.Err(); err != nil {
			return err
		}
		authorized = true
		return nil
	}
	switch {
	case errors.Is(err, storage.ErrProposalMissing):
		var offer provider.SignedOffer
		if i == 0 {
			offer, err = s.ad.Local(ctx)
			if err != nil && !s.ad.Occupied() && ctx.Err() == nil {
				// A long wait between boot and the CLI call can age out the
				// installation check. Only a local command may refresh it.
				if err = s.ad.CheckInstallation(ctx, s.reference); err == nil {
					offer, err = s.ad.Local(ctx)
				}
			}
		} else {
			offer, err = h.QueryLeaseOffer(ctx, c, func(retry context.Context) error {
				if err := s.checkPlacement(retry, caller); err != nil {
					return err
				}
				// A concurrent journal decision must go through explicit
				// reconciliation, even when the previous offer never arrived.
				_, _, state := s.db.StageLease(retry, k, nil)
				if !errors.Is(state, storage.ErrProposalMissing) || !s.canIssue(time.Now()) {
					return errRequester
				}
				return s.manager.CheckClock(retry)
			})
		}
		if err != nil {
			return nil, err
		}
		if err := beforeSubmit(ctx); err != nil {
			return nil, err
		}
		proposal, err = h.ProposeLease(slot, offer)
		if err != nil {
			return nil, err
		}
		return leases.SubmitChecked(ctx, h, s.db, k, c, slot, proposal, beforeSubmit)

	case err != nil:
		return nil, err
	case len(receipt) == 0:
		// An uncertain send can only be retried with the journaled bytes.
		receipt, err = leases.SubmitChecked(ctx, h, s.db, k, c, slot, nil, beforeSubmit)
		return receipt, recoveryError(err, authorized && ctx.Err() == nil, slot, proposal, time.Now())
	}
	// A cached receipt alone does not reopen a connection. Confirm the
	// original signed proposal on the exact listener and require byte parity.
	replay, err := h.RequestLease(ctx, c, slot, proposal)
	if err != nil || !bytes.Equal(replay, receipt) {
		return nil, leases.ErrDenied
	}
	if err := s.db.ConfirmLease(ctx, k, proposal, replay); err != nil {
		return nil, err
	}
	return receipt, nil
}

// An expired offer can still recover an earlier countersignature. Never
// attribute a local authorization failure or cancellation to the provider.
func recoveryError(err error, authorized bool, slot leases.Slot, raw []byte, now time.Time) error {
	if err != nil && authorized && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) &&
		!errors.Is(err, storage.ErrLeaseClock) && expiredProposal(slot, raw, now) {
		return placement.ErrOfferExpired
	}
	return err
}

func expiredProposal(slot leases.Slot, raw []byte, now time.Time) bool {
	req, err := peer.OpenLeaseRequest(raw, slot.Requester[:])
	if err != nil || req.Slot != slot {
		return false
	}
	_, err = peer.VerifyOffer(req.Offer, slot.Network, slot.Provider[:], slot.Requester[:], req.Nonce, now)
	return errors.Is(err, records.ErrExpired)
}

// Check the original intervals at boot. An already prepared schedule can
// still be confirmed after the last opportunity to issue a fresh one.
func usableStandby(members []routing.SelectionMember, skew time.Duration) bool {
	return len(members) == 4 && routing.CanIssueHandover([4]routing.SelectionMember(members), 0, skew)
}

func (s *requesterSession) canIssue(now time.Time) bool {
	return len(s.members) == 3 || len(s.members) == 4 &&
		routing.CanIssueHandover([4]routing.SelectionMember(s.members), now.UnixMilli(), s.skew)
}

// Only new v2 authorizations and unconfirmed submissions need this
// earlier deadline. Exact receipts can still reconcile an older issue.
func (s *requesterSession) issueContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithDeadline(ctx, time.UnixMilli(s.members[0].Slot.EndsMS).Add(-2*s.skew))
}

// The control server authenticates and serializes this operation. Each
// participant has its own durable journal. A timeout may leave prior holds
// outstanding. A retry reconciles them without purchasing additional slots.
func (s *requesterSession) reserve(parent context.Context, h *p2p.Host, caller, deployment string, digest [32]byte) ([4][32]byte, error) {
	var zero, out [4][32]byte
	if parent.Err() != nil || s.life.Err() != nil || deployment != s.deployment || digest != s.digest ||
		!h.CanRequestLeases() || !s.matches(h.Contact(), s.members) || !s.enter() {
		return zero, errRequester
	}
	defer s.leave()
	// Publishing A's source is required for B and C to pull during
	// reservation. It cannot authorize launch after a partial retry.
	s.reserved.Store(false)
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	stop := context.AfterFunc(s.life, cancel)
	defer stop()
	if err := s.manager.CheckClock(ctx); err != nil {
		return zero, err
	}
	authorization := ctx
	if !s.canIssue(time.Now()) {
		// PreparedHandover verifies the persisted schedule and all four
		// receipts. A late retry can never introduce another reservation.
		plan, _, err := s.db.PreparedHandover(ctx, caller, deployment, s.release)
		if err != nil || !s.canIssue(time.UnixMilli(plan.IssuedMS)) {
			return zero, errRequester
		}
		if err := s.manager.CheckClock(ctx); err != nil {
			return zero, err
		}
	} else if len(s.members) == 4 {
		var stopAuthorization context.CancelFunc
		authorization, stopAuthorization = s.issueContext(ctx)
		defer stopAuthorization()
	}
	if err := s.db.AuthorizePlacement(authorization, caller, deployment, digest, s.release, s.history); err != nil {
		return zero, err
	}
	for i := range s.members {
		receipt, err := s.reserveMember(ctx, h, caller, i)
		if err != nil {
			return zero, err
		}
		out[i] = sha256.Sum256(receipt)
		if i == 0 {
			// Serve only the pinned public component from the independently
			// checked local installation. No CLI path or remote bytes are used.
			src, err := s.transfer.Source(caller, []leases.Slot{s.members[1].Slot, s.members[2].Slot})
			if err != nil {
				return zero, err
			}
			if err := src.Stage(ctx, s.reference); err != nil {
				return zero, err
			}
			if err := s.readiness.Attach(ctx, s.transfer); err != nil {
				return zero, err
			}
			s.source.Store(src)
		}
	}
	if err := s.checkPlacement(ctx, caller); err != nil {
		return zero, err
	}
	if s.life.Err() != nil || ctx.Err() != nil || !s.ad.Occupied() {
		return zero, errRequester
	}
	s.reserved.Store(true)
	return out, nil
}
