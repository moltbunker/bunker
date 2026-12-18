package rpc

import v1 "bunker.local/node/internal/rpc/controlv1"

// CheckProviderStatus checks closed scheduler reasons and reservation
// invariants. Bind the profile and boot to the authenticated session too.
func CheckProviderStatus(s *v1.ProviderStatus) error {
	if CheckKnown(s) != nil || len(s.Profile) > 64 || !identifier.MatchString(s.Profile) || s.Generation == 0 ||
		s.MaxJobs > 256 || s.MemoryBytes > 1<<40 || s.StorageBytes > 1<<50 || s.TrafficBytesPerSecond > 1<<40 ||
		s.HeldJobs > s.MaxJobs || s.HeldMemoryBytes > s.MemoryBytes || s.HeldStorageBytes > s.StorageBytes ||
		s.HeldTrafficBytesPerSecond > s.TrafficBytesPerSecond || s.HeldMemoryBytes < uint64(s.HeldJobs) {
		return ErrControl
	}
	if s.HeldJobs == 0 && (s.HeldMemoryBytes != 0 || s.HeldStorageBytes != 0 || s.HeldTrafficBytesPerSecond != 0) {
		return ErrControl
	}
	// Draining has priority over all other pause reasons, including zero limits.
	if s.Reason == "draining" {
		return nil
	}
	if (s.Reason == "disabled") != (s.MaxJobs == 0 || s.MemoryBytes == 0) {
		return ErrControl
	}
	switch s.Reason {
	case "ready":
		if s.HeldJobs == s.MaxJobs || s.HeldMemoryBytes == s.MemoryBytes {
			return ErrControl
		}
	case "disabled", "telemetry", "sleep", "memory", "disk", "battery", "capacity":
	default:
		return ErrControl
	}
	return nil
}
