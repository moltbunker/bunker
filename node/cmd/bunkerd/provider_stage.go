package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log/slog"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/provider/leases"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
)

// Staging and serving are disjoint transport configurations. One daemon
// accepts a single preapproved lease from its invited requester. Only
// initial replicas may pull a component or answer probes from that peer.
type stagedProvider struct {
	*providerSession
	readiness *leases.Readiness
	retention *leases.Retention
	accepted  chan struct{}
	life      context.Context
	cutover   time.Time // nonzero for the reservation-only standby
}

func (in *stageInput) prepare(lifetime, ctx context.Context, dir string, id *peer.Identity, db *storage.Store, capacity *scheduler.Scheduler, cfg *p2p.Config) (*stagedProvider, error) {
	if in == nil || cfg == nil || id == nil || in.standby != (in.slot.Slot == 1) ||
		in.slot.Provider == in.slot.Requester || !bytes.Equal(id.Public(), in.slot.Provider[:]) ||
		len(cfg.Invited) != 1 || !bytes.Equal(cfg.Invited[0], in.slot.Requester[:]) ||
		cfg.Advertiser != nil || cfg.Leases != nil || cfg.Readiness != nil || cfg.Retention != nil ||
		cfg.Paper != nil || cfg.Directory != nil || cfg.Artifacts != nil {
		return nil, errStageProvider
	}
	session, err := openPaperLease(ctx, dir, id, db, capacity, in.slot, in.release, in.worker, in.validator, true, 0)
	if err != nil {
		return nil, err
	}
	return in.bindStaging(lifetime, ctx, session, cfg)
}

func (in *stageInput) bindStaging(lifetime, ctx context.Context, session *providerSession, cfg *p2p.Config) (*stagedProvider, error) {
	life, stop := context.WithDeadline(lifetime, time.UnixMilli(in.slot.EndsMS))
	session.stop = stop
	s := &stagedProvider{providerSession: session, accepted: make(chan struct{}, 1), life: life}
	if in.standby {
		s.cutover = time.UnixMilli(in.slot.StartsMS)
		// The advertiser keeps its local installation measurement. Never
		// make the transfer or replica available to standby staging.
		session.transfer, session.replica = nil, nil
	} else {
		readiness, probeErr := session.manager.ApproveProbe(in.slot, session.replica.Probe())
		retention, copyErr := session.transfer.ApproveRetention()
		if probeErr != nil || copyErr != nil {
			_ = session.shutdown(ctx)
			return nil, errStageProvider
		}
		s.readiness, s.retention = readiness, retention
		cfg.Retention, cfg.Readiness = s, s
	}
	cfg.Advertiser, cfg.Leases = session.ad, s
	return s, nil
}

func (s *stagedProvider) Matches(network string, id *peer.Identity, ad *provider.Advertiser) bool {
	return s.manager.Matches(network, id, ad)
}
func (s *stagedProvider) MatchesReadiness(network string, id *peer.Identity) bool {
	return s.readiness != nil && s.readiness.MatchesReadiness(network, id)
}
func (s *stagedProvider) MatchesRetention(network string, id *peer.Identity) bool {
	return s.retention != nil && s.retention.MatchesRetention(network, id)
}

func (s *stagedProvider) Reserve(ctx context.Context, key ed25519.PublicKey, proposal []byte) ([]byte, error) {
	if s.life.Err() != nil || !s.enter() {
		return nil, leases.ErrDenied
	}
	defer s.leave()
	reserve := s.manager.Reserve
	if !s.cutover.IsZero() {
		reserve = s.manager.ReserveStandby
	}
	receipt, err := reserve(ctx, key, proposal)
	// The lifetime of the pull belongs to the provider, never the stream.
	// Coalesce retries, including a lost response after a durable commit.
	if s.ad.Occupied() {
		select {
		case s.accepted <- struct{}{}:
		default:
		}
	}
	return receipt, err
}

func (s *stagedProvider) ProbeReady(ctx context.Context, key []byte, p peer.Probe) ([]byte, error) {
	if s.readiness == nil || s.life.Err() != nil || !s.enter() {
		return nil, leases.ErrDenied
	}
	defer s.leave()
	return s.readiness.ProbeReady(ctx, key, p)
}

func (s *stagedProvider) ProbeRetention(ctx context.Context, key []byte, p peer.Probe) ([]byte, error) {
	if s.retention == nil || s.life.Err() != nil || !s.enter() {
		return nil, leases.ErrDenied
	}
	defer s.leave()
	return s.retention.ProbeRetention(ctx, key, p)
}

// The supervisor's own timer refreshes a short-lived installation
// measurement. A peer cannot ask for another test or extend the window.
// Only this one task can call Retain or Attach on this installation.
func (s *stagedProvider) start(host *p2p.Host, log *slog.Logger) {
	if !s.enter() {
		return
	}
	go func() {
		defer s.leave()
		ctx := s.life
		if !s.cutover.IsZero() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, s.cutover)
			defer cancel()
			defer s.ad.SetOffering(false)
		}
		tick := time.NewTicker(10 * time.Second)
		defer tick.Stop()
		for !s.ad.Occupied() {
			select {
			case <-ctx.Done():
				return
			case <-s.accepted:
			case <-tick.C:
				if !s.ad.Occupied() {
					if err := s.ad.CheckInstallation(ctx, s.reference); err != nil && !s.ad.Occupied() && ctx.Err() == nil {
						log.WarnContext(ctx, "provider_qualification_unavailable")
					}
				}
			}
		}
		tick.Stop()
		if !s.cutover.IsZero() {
			log.InfoContext(ctx, "standby_reserved")
			return
		}

		// The source requires its own committed copy of the receipt. An early
		// request can race that transaction. Poll with capped backoff through
		// disconnects. FetchChunkOnInbound never opens an outbound connection.
		delay := 250 * time.Millisecond
		for attempt := 0; s.ad.Occupied() && ctx.Err() == nil; attempt++ {
			pull, finish := context.WithTimeout(ctx, 20*time.Second)
			err := s.transfer.Retain(pull, host)
			if err == nil {
				err = s.readiness.Attach(pull, s.transfer)
			}
			finish()
			if err == nil {
				log.InfoContext(ctx, "provider_staged")
				return
			}
			if !s.ad.Occupied() {
				log.WarnContext(ctx, "provider_hold_ended")
				return
			}
			if attempt == 2 && ctx.Err() == nil {
				log.WarnContext(ctx, "provider_waiting_for_component")
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = min(delay*2, 8*time.Second)
		}
	}()
}
