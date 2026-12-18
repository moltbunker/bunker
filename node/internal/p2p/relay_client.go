//go:build darwin || linux

package p2p

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"time"

	provider "bunker.local/node/internal/identity/peer"
	"github.com/libp2p/go-libp2p/core/network"
)

// prepare checks both independent pins before any network access and takes
// one call token. The provider holds the token until its stream terminates.
func (h *Host) prepare(ctx context.Context, relay Contact, other ed25519.PublicKey, ticket Ticket, serving bool) (provider.ProbeBinding, error) {
	var b provider.ProbeBinding
	if err := ctx.Err(); err != nil {
		return b, err
	}
	if h.transport == nil || h.ctx.Err() != nil {
		return b, ErrDisabled
	}
	r, err := peerID(relay.PublicKey)
	p, otherErr := peerID(other)
	now := time.Now().UnixMilli()
	if err != nil || otherErr != nil || r == p || h.gate.peers[r] == nil || h.gate.peers[p] == nil ||
		ticket.ID == [32]byte{} || ticket.ExpiresMS <= now || ticket.ExpiresMS > now+MaxProbeTTL.Milliseconds() {
		return b, ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
	default:
		return b, ErrBusy
	}
	b = provider.ProbeBinding{Network: h.network, Client: [32]byte(h.contact.PublicKey),
		Provider: [32]byte(other), Relay: [32]byte(relay.PublicKey), Ticket: ticket.ID, ExpiresMS: ticket.ExpiresMS}
	if serving {
		b.Client, b.Provider = b.Provider, b.Client
	}
	return b, nil
}

func (h *Host) relayContext(parent context.Context, expires int64) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(parent, min(probeTimeout, time.Until(time.UnixMilli(expires))))
	stop := context.AfterFunc(h.ctx, cancel)
	return ctx, func() { stop(); cancel() }
}

func probeError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// ReserveProbe establishes an outbound path for exactly one client. Cancel
// parent or call Close to withdraw the slot. There are no automatic renewals.
func (h *Host) ReserveProbe(parent context.Context, relay Contact, client ed25519.PublicKey, ttl time.Duration) (*Reservation, error) {
	if ttl <= 0 || ttl > MaxProbeTTL {
		return nil, ErrConfig
	}
	ticket := Ticket{ExpiresMS: time.Now().Add(ttl).UnixMilli()}
	if _, err := rand.Read(ticket.ID[:]); err != nil {
		return nil, err
	}
	b, err := h.prepare(parent, relay, client, ticket, true)
	if err != nil {
		return nil, err
	}
	held := false
	defer func() {
		if !held {
			<-h.calls
		}
	}()
	ctx, cancel := h.relayContext(parent, ticket.ExpiresMS)
	defer cancel()
	s, stop, err := h.openStream(ctx, relay, h.relayProtocol("reserve"))
	if err != nil {
		return nil, probeError(ctx, err)
	}
	defer stop()
	var intro [72]byte
	copy(intro[:], b.Client[:])
	copy(intro[32:], b.Ticket[:])
	binary.BigEndian.PutUint64(intro[64:], uint64(b.ExpiresMS))
	var ack [1]byte
	if put(s, intro[:]) != nil {
		_ = s.Reset()
		return nil, probeError(ctx, ErrProbe)
	}
	expires := time.UnixMilli(b.ExpiresMS)
	if _, err := io.ReadFull(s, ack[:]); err != nil || ack[0] != 1 || !stop() || ctx.Err() != nil || s.SetDeadline(expires) != nil {
		_ = s.Reset()
		return nil, probeError(ctx, ErrProbe)
	}
	h.relay.mu.Lock()
	defer h.relay.mu.Unlock()
	if h.ctx.Err() != nil {
		_ = s.Reset()
		return nil, ErrDisabled
	}
	life, end := context.WithDeadline(parent, expires)
	res := &Reservation{ticket: ticket, done: make(chan struct{}), cancel: end}
	held = true
	h.relay.active.Go(func() {
		defer close(res.done)
		defer func() { <-h.calls }()
		defer end()
		stopHost := context.AfterFunc(h.ctx, end)
		defer stopHost()
		stopReset := context.AfterFunc(life, func() { _ = s.Reset() })
		defer stopReset()
		if h.respondThrough(life, s, b) != nil {
			_ = s.Reset()
			return
		}
		_ = s.Close()
	})
	return res, nil
}

func (h *Host) respondThrough(ctx context.Context, s network.Stream, b provider.ProbeBinding) error {
	raw, err := readProof(s)
	if err != nil || ctx.Err() != nil {
		return ErrProbe
	}
	reply, err := h.identity.Answer(b, raw)
	if err != nil || ctx.Err() != nil || put(s, reply) != nil || s.CloseWrite() != nil {
		return ErrProbe
	}
	h.received.Add(1)
	return nil
}

// ProbeVia requires a response signed by the expected provider over this
// client's fresh nonce. A dishonest relay can withhold or delay the exchange.
func (h *Host) ProbeVia(parent context.Context, relay Contact, target ed25519.PublicKey, ticket Ticket) error {
	b, err := h.prepare(parent, relay, target, ticket, false)
	if err != nil {
		return err
	}
	defer func() { <-h.calls }()
	ctx, cancel := h.relayContext(parent, ticket.ExpiresMS)
	defer cancel()
	s, stop, err := h.openStream(ctx, relay, h.relayProtocol("forward"))
	if err != nil {
		h.failed.Add(1)
		return probeError(ctx, err)
	}
	defer stop()
	ok := false
	defer func() {
		if ok {
			_ = s.Close()
		} else {
			h.failed.Add(1)
			_ = s.Reset()
		}
	}()
	request, nonce, err := h.identity.Challenge(b)
	if err != nil || put(s, ticket.ID[:]) != nil || put(s, request) != nil || s.CloseWrite() != nil {
		return probeError(ctx, ErrProbe)
	}
	reply, err := readProof(s)
	if err != nil || provider.VerifyAnswer(b, nonce, reply) != nil || ctx.Err() != nil {
		return probeError(ctx, ErrProbe)
	}
	ok = true
	h.sent.Add(1)
	return nil
}
