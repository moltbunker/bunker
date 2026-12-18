//go:build darwin || linux

package provider

import (
	"bytes"
	"context"

	"bunker.local/node/internal/scheduler"
)

// CheckAdmission requires the current operator configuration and a fresh,
// qualified runtime for the exact offered profile. The scheduler separately
// reserves the requested resource vector and rechecks it before commit.
func (a *Advertiser) CheckAdmission(ctx context.Context, capacity *scheduler.Scheduler, o Offer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.Mode().CanProvide() || a.capacity != capacity || a.config.Network != o.Network || a.config.Terms != o.Terms ||
		a.config.Runtime == nil || !bytes.Equal(a.identity.Public(), o.Provider[:]) ||
		a.Mode() == ProviderOnly && o.Provider == o.Requester ||
		a.config.LocalOnly && o.Provider != o.Requester {
		return ErrUnavailable
	}
	status := a.config.Runtime(o.Terms)
	_, end := capacity.Remaining()
	_, _, err := a.window(status, end)
	return err
}
