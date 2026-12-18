package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/provider/leases"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
)

// The transport may start before local control is ready. Keep both inbound
// methods closed until every startup check succeeds. On stop, reject new
// calls before joining the requests that can still touch profile state.
type providerSession struct {
	staging   bool
	ad        *provider.Advertiser
	replica   *runtime.PaperReplica
	reference []byte
	stop      context.CancelFunc
	manager   *leases.Manager
	cache     *artifacts.Store

	transfer *leases.Transfer
	mu       sync.Mutex
	ready    bool
	sealed   bool
	active   int
	idle     chan struct{}
}

func (s *providerSession) enter() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ready {
		return false
	}
	s.active++
	return true
}
func (s *providerSession) leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	if s.active == 0 && s.sealed {
		close(s.idle)
	}
}

func (s *providerSession) enable() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready = !s.sealed
	if s.ready && s.staging {
		s.ad.SetOffering(true)
	}
}

func (s *providerSession) seal() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sealed {
		return
	}
	s.sealed = true
	s.ready = false
	if s.ad != nil {
		s.ad.SetOffering(false)
	}
	if s.active == 0 {
		close(s.idle)
	}
}

func (s *providerSession) drain() {
	s.seal()
	if s.stop != nil {
		s.stop()
	}
	// Manager.Close cancels active calls and frees the two reserved
	// slots without changing the persistent receipt.
	_ = s.manager.Close()
}

func (s *providerSession) shutdown(ctx context.Context) error {
	s.drain()
	// All calls have bounded deadlines and were canceled by drain. A
	// missed shutdown deadline must leave the boot marked unclean, but
	// cannot release the profile lock while workers are still exiting.
	<-s.idle
	return errors.Join(ctx.Err(), s.cache.Close())
}

// One profile has one installed, measured pair of executables and
// one local slot. Neither the worker nor the cache path comes from a peer.
func openPaperLease(ctx context.Context, dir string, id *peer.Identity, db *storage.Store, capacity *scheduler.Scheduler, slot leases.Slot, v release.Verified, worker, validation string, staging bool, skew time.Duration) (_ *providerSession, result error) {
	var base time.Time
	if skew != 0 {
		base = time.Now()
	}
	if err := monitor.SampleOnce(ctx, dir, capacity); err != nil {
		return nil, errCheckTelemetry
	}
	free, _ := capacity.Remaining()
	lease, err := provider.PaperCapacity(free)
	if err != nil || slot.StorageBytes < paper.ComponentBytes || slot.StorageBytes > lease.StorageBytes || slot.TrafficBytesPerSecond > lease.TrafficBytesPerSecond {
		return nil, errCheckCapacity
	}
	if pin := v.Pin(); slot.Network != pin.Network || slot.Agent != pin.Agent || slot.Generation != pin.Generation || slot.Release != pin.Digest {
		return nil, errPaper
	}
	replica, validator, reference, err := runtime.OpenPaperReleaseInstallation(ctx, dir, worker, validation, capacity, v)
	if err != nil {
		return nil, errPaper
	}
	mode := provider.ProviderOnly
	if slot.Provider == slot.Requester {
		if slot.Slot != 1 {
			return nil, errPaper
		}
		mode = provider.Hybrid
	}
	ad, err := provider.NewPaperAdvertiser(provider.Config{
		Mode: mode, LocalOnly: mode == provider.Hybrid, Network: slot.Network,
		OfferUntil: time.UnixMilli(slot.EndsMS),
		Terms:      provider.Terms{Limits: slot.Limits, WorkerMemoryBytes: slot.WorkerMemoryBytes, RetentionSeconds: v.Placement().DurationSeconds},
	}, id, capacity, replica, validator)
	if err != nil || ad.CheckInstallation(ctx, reference) != nil {
		return nil, errPaper
	}
	ad.SetOffering(false)
	manager, err := leases.Open(ctx, leases.Config{Network: slot.Network, Identity: id, Advertiser: ad, Capacity: capacity, Store: db, Approved: []leases.Slot{slot}, Now: time.Now, ClockBase: base, ClockError: skew})
	if err != nil {
		return nil, errPaper
	}
	defer func() {
		if result != nil {
			_ = manager.Close()
		}
	}()

	// An empty manager is a valid new provider but is never a restoration.
	if !staging && (!ad.Occupied() || capacity.Stats().ActiveJobs != slot.Limits.ParallelEvents) {
		return nil, errPaper
	}
	if staging {
		if err := os.Mkdir(filepath.Join(dir, "components"), 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, errStageProvider
		}
	}
	cache, err := artifacts.Open(ctx, filepath.Join(dir, "components"), slot.StorageBytes)
	if err != nil {
		return nil, errPaper
	}
	defer func() {
		if result != nil {
			_ = cache.Close()
		}
	}()
	transfer, err := manager.Transfer(slot, v, cache, validator)
	if err != nil {
		return nil, errPaper
	}
	return &providerSession{staging: staging, ad: ad, replica: replica, reference: reference, manager: manager, cache: cache, transfer: transfer, idle: make(chan struct{})}, nil
}
