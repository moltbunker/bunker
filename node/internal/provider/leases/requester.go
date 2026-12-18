//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"slices"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/storage"
)

// Keep one bounded snapshot for both the endpoint commitment and the dial.
// Hybrid requests bypass dialing, so their destination must independently
// match the current listener set, even when recovering a cached receipt.
func leaseDestination(s Slot, local, remote p2p.Contact) (p2p.Contact, [32]byte, error) {
	if !bytes.Equal(local.PublicKey, s.Requester[:]) || !bytes.Equal(remote.PublicKey, s.Provider[:]) ||
		p2p.ValidateContact(remote) != nil {
		return p2p.Contact{}, [32]byte{}, ErrDenied
	}
	selected := p2p.Contact{PublicKey: bytes.Clone(remote.PublicKey), Addrs: slices.Clone(remote.Addrs)}
	endpoint, err := p2p.ReadinessEndpoint(s.Network, selected)
	if err != nil {
		return p2p.Contact{}, [32]byte{}, ErrDenied
	}
	if s.Provider == s.Requester {
		actual, err := p2p.ReadinessEndpoint(s.Network, local)
		if err != nil || actual != endpoint {
			return p2p.Contact{}, [32]byte{}, ErrDenied
		}
	}
	return selected, endpoint, nil
}

// Submit stages an approved request before contacting the provider. Pass nil
// as proposal on recovery. A stored receipt proves historical acceptance only.
// Cancellation racing a successful remote commit can leave an outstanding
// remote hold until provider cleanup or its schedule's exclusive end.
func Submit(ctx context.Context, h *p2p.Host, store *storage.Store, intent storage.LeaseIntent,
	remote p2p.Contact, s Slot, proposal []byte) ([]byte, error) {
	return submit(ctx, h, store, intent, remote, s, proposal, nil)
}

// SubmitChecked rechecks the requester's authority after the journal
// transaction, before dispatch or return of a cached receipt. A failed
// check preserves the staged proposal for exact reconciliation.
func SubmitChecked(ctx context.Context, h *p2p.Host, store *storage.Store, intent storage.LeaseIntent,
	remote p2p.Contact, s Slot, proposal []byte, check func(context.Context) error) ([]byte, error) {
	if check == nil {
		return nil, ErrDenied
	}
	return submit(ctx, h, store, intent, remote, s, proposal, check)
}

func submit(ctx context.Context, h *p2p.Host, store *storage.Store, intent storage.LeaseIntent,
	remote p2p.Contact, s Slot, proposal []byte, check func(context.Context) error) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !h.CanRequestLeases() || store == nil || !s.Valid() || intent.Deployment != s.Deployment || intent.LeaseID != s.ID || s.Network != h.NetworkID() {
		return nil, ErrDenied
	}
	remote, endpoint, err := leaseDestination(s, h.Contact(), remote)
	if err != nil || intent.Endpoint != [32]byte{} && intent.Endpoint != endpoint {
		return nil, ErrDenied
	}
	intent.Endpoint = endpoint
	pin, err := store.PeerPin(ctx)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(pin, s.Requester[:]) {
		return nil, ErrDenied
	}
	if proposal != nil {
		r, err := peer.OpenLeaseRequest(proposal, pin)
		if err != nil || r.Slot != s {
			return nil, ErrDenied
		}
	}
	raw, receipt, err := store.StageLease(ctx, intent, proposal)
	if err != nil {
		return nil, err
	}
	if check != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := check(ctx); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if len(receipt) > 0 {
		if _, err := peer.VerifyLease(s, raw, receipt, time.Now()); err != nil {
			return nil, err
		}
		return receipt, nil
	}
	receipt, err = h.RequestLease(ctx, remote, s, raw)
	if err != nil {
		return nil, err
	}
	if err := store.ConfirmLease(ctx, intent, raw, receipt); err != nil {
		return nil, err
	}
	return receipt, nil
}
