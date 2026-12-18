//go:build darwin || linux

package provider

import (
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/settings"
)

// A live lease holds the signed slot budget. Each supervised child currently
// also needs an independent temporary reservation through exit and cleanup.
// Keep room for the entire advertised parallelism on the same scheduler.
func paperHeadroom() settings.Limits {
	limits, memory, scratch := runtime.PaperRequirements()
	n := uint64(limits.ParallelEvents)
	return settings.Limits{MaxJobs: limits.ParallelEvents, MemoryBytes: n * memory, StorageBytes: n * scratch}
}

// LeaseHeadroom is checked under the scheduler lock during admission.
// A single reference installation has a single shared pool of worker slots.
func (a *Advertiser) LeaseHeadroom() settings.Limits {
	if a == nil || a.installation == nil {
		return settings.Limits{}
	}
	return paperHeadroom()
}

// PaperCapacity is the lease portion of a current, uncommitted host sample.
// It is a point-in-time ceiling only. New work must still reserve its share.
func PaperCapacity(free settings.Limits) (settings.Limits, error) {
	spare := paperHeadroom()
	if free.MaxJobs < 2*spare.MaxJobs || free.MemoryBytes < 2*spare.MemoryBytes ||
		free.StorageBytes < spare.StorageBytes+paper.ComponentBytes ||
		free.TrafficBytesPerSecond < paper.MaxExchangeBytes {
		return settings.Limits{}, ErrUnavailable
	}
	return settings.Limits{MaxJobs: spare.MaxJobs, MemoryBytes: spare.MemoryBytes,
		StorageBytes: free.StorageBytes - spare.StorageBytes, TrafficBytesPerSecond: free.TrafficBytesPerSecond}, nil
}

// CheckSlots limits the installed profile to one planned lease. Its two
// concurrent worker slots cannot be sold again under another lease ID.
func (a *Advertiser) CheckSlots(slots []peer.LeaseSlot) error {
	if a == nil {
		return ErrConfig
	}
	if a.installation == nil {
		return nil
	}
	if len(slots) != 1 {
		return ErrConfig
	}
	s := slots[0]
	if s.Limits != a.config.Terms.Limits || s.WorkerMemoryBytes != a.config.Terms.WorkerMemoryBytes ||
		s.StorageBytes < paper.ComponentBytes || s.TrafficBytesPerSecond < paper.MaxExchangeBytes {
		return ErrConfig
	}
	return nil
}
