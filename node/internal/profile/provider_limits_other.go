//go:build !linux && (!darwin || !arm64 || !cgo)

package profile

import "context"

const ManagedLimitsSupported = false

func ManagedLimits(context.Context, string, string, string) (ProviderLimits, error) {
	return ProviderLimits{}, ErrUnsafe
}

func (*Profile) AllowsBundledPaper() bool { return false }
