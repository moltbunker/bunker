//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"io"
	"slices"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
)

func (h *Host) leaseProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/reserve-lease/1.0.0")
}

func (h *Host) serveLease(pid protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || pid != h.leaseProtocol() || h.ctx.Err() != nil || h.leases == nil {
		return ErrDenied
	}
	requester, err := s.Conn().RemotePublicKey().Raw()
	if err != nil {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(h.ctx, probeTimeout)
	defer cancel()
	raw, err := io.ReadAll(io.LimitReader(s, peer.MaxProposalBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > peer.MaxProposalBytes {
		return ErrDenied
	}
	receipt, err := h.leases.Reserve(ctx, requester, raw)
	if err != nil || len(receipt) == 0 || len(receipt) > peer.MaxReceiptBytes {
		return ErrDenied
	}
	return put(s, receipt)
}

// ProposeLease binds the independently approved slot and verified offer.
// Persist the exact returned bytes before submission so a retry can recover a
// lost acknowledgement without issuing a new request.
func (h *Host) ProposeLease(slot peer.LeaseSlot, offer provider.SignedOffer) ([]byte, error) {
	if h.transport == nil || h.ctx.Err() != nil {
		return nil, ErrDisabled
	}
	if !h.advertiser.Mode().CanAuthor() || h.network != slot.Network {
		return nil, ErrDenied
	}
	if slot.Provider == slot.Requester {
		if h.advertiser.Mode() != provider.Hybrid || h.leases == nil {
			return nil, ErrDenied
		}
	} else if id, err := peerID(slot.Provider[:]); err != nil || h.gate.peers[id] == nil {
		return nil, ErrDenied
	}
	return h.identity.ProposeLease(slot, offer.Envelope, offer.Offer.Nonce, time.Now())
}

// AwaitLeaseDial respects libp2p cooldowns before the requester rechecks
// the exact journal and signs or resends anything. It cannot dial or
// dispatch a proposal. A cancelled wait cannot outlive this host.
func (h *Host) AwaitLeaseDial(ctx context.Context, remote Contact, slot peer.LeaseSlot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !h.CanRequestLeases() {
		return ErrDisabled
	}
	if !slot.Valid() || slot.Network != h.network || slot.Requester == slot.Provider ||
		!bytes.Equal(h.contact.PublicKey, slot.Requester[:]) || !bytes.Equal(remote.PublicKey, slot.Provider[:]) {
		return ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return ErrBusy
	}
	return h.awaitLeaseDial(ctx, remote, slot.EndsMS)
}

// Wait only when all authorized addresses are cooling down. Never
// clear a penalty or start a fresh dial on behalf of the local caller.
func (h *Host) awaitLeaseDial(ctx context.Context, remote Contact, endsMS int64) error {
	id, err := peerID(remote.PublicKey)
	addrs, addrErr := parseAddresses(remote.Addrs, false)
	if err != nil || addrErr != nil || h.gate.peers[id] == nil {
		return ErrDenied
	}
	sw, ok := h.transport.Network().(*swarm.Swarm)
	if !ok {
		return ErrDisabled
	}
	limit := time.Now().Add(5500 * time.Millisecond)
	end := time.UnixMilli(endsMS)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if h.ctx.Err() != nil {
			return ErrDisabled
		}
		now := time.Now()
		if !now.Before(end) {
			return ErrDenied
		}
		if !now.Before(limit) {
			return ErrProbe
		}
		for _, addr := range addrs {
			if !sw.Backoff().Backoff(id, addr) {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-h.ctx.Done():
			return ErrDisabled
		case <-time.After(min(50*time.Millisecond, limit.Sub(now), end.Sub(now))):
		}
	}
}

// RequestLease issues one bounded request, verifies both signatures and
// returns the provider's original signed receipt. No job is dispatched.
func (h *Host) RequestLease(parent context.Context, remote Contact, slot peer.LeaseSlot, proposal []byte) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if h.transport == nil || h.ctx.Err() != nil {
		return nil, ErrDisabled
	}
	if !h.advertiser.Mode().CanAuthor() || h.network != slot.Network || !bytes.Equal(remote.PublicKey, slot.Provider[:]) {
		return nil, ErrDenied
	}
	if slot.Provider != slot.Requester {
		if len(remote.Addrs) > 2 || len(proposal) > peer.MaxProposalBytes {
			return nil, ErrDenied
		}
		// Pin the caller's exact inputs across authentication and dispatch.
		remote = Contact{PublicKey: slot.Provider[:], Addrs: slices.Clone(remote.Addrs)}
		proposal = bytes.Clone(proposal)
	}
	req, err := peer.OpenLeaseRequest(proposal, h.contact.PublicKey)
	if err != nil || req.Slot != slot || time.Now().UnixMilli() >= slot.EndsMS {
		return nil, ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return nil, ErrBusy
	}
	timeout := probeTimeout
	if slot.Provider != slot.Requester {
		timeout = min(timeout, time.Until(time.UnixMilli(slot.EndsMS)))
		if timeout <= 0 {
			return nil, ErrDenied
		}
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	stopHost := context.AfterFunc(h.ctx, cancel)
	defer stopHost()
	var receipt []byte
	if slot.Provider == slot.Requester {
		if h.advertiser.Mode() != provider.Hybrid || h.leases == nil {
			return nil, ErrDenied
		}
		receipt, err = h.leases.Reserve(ctx, h.contact.PublicKey, proposal)
	} else {
		receipt, err = h.sendLease(ctx, remote, proposal)
	}
	if err != nil {
		return nil, probeError(ctx, err)
	}
	if _, err := peer.VerifyLease(slot, proposal, receipt, time.Now()); err != nil {
		return nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return receipt, nil
}

func (h *Host) sendLease(ctx context.Context, remote Contact, proposal []byte) ([]byte, error) {
	s, stop, err := h.openStream(ctx, remote, h.leaseProtocol())
	if err != nil {
		return nil, err
	}
	defer stop()
	if put(s, proposal) != nil || s.CloseWrite() != nil {
		_ = s.Reset()
		return nil, ErrDenied
	}
	reply, err := io.ReadAll(io.LimitReader(s, peer.MaxReceiptBytes+1))
	if err != nil || len(reply) == 0 || len(reply) > peer.MaxReceiptBytes {
		_ = s.Reset()
		return nil, ErrDenied
	}
	_ = s.Close()
	return reply, nil
}

// CanRequestLeases is local role policy. Caller authentication and slot
// approval must still be checked before accessing the requester journal.
func (h *Host) CanRequestLeases() bool {
	return h != nil && h.transport != nil && h.ctx.Err() == nil && h.advertiser.Mode().CanAuthor()
}
