//go:build darwin || linux

package p2p

import (
	"encoding/binary"
	"io"
	"time"

	provider "bunker.local/node/internal/identity/peer"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// A test relay only transfers a single small proof in each direction on an
// already authenticated provider stream. It cannot dial a requested address.
func (h *Host) relayProtocol(name string) protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/probe-" + name + "/1.0.0")
}

func (h *Host) enableProbeRelay() {
	h.relay.slots = make(map[[32]byte]*slot)
	h.transport.Mux().AddHandler(h.relayProtocol("reserve"), h.serveReserve)
	h.transport.Mux().AddHandler(h.relayProtocol("forward"), h.serveForward)
}

func (h *Host) ReservationCount() int {
	h.relay.mu.Lock()
	defer h.relay.mu.Unlock()
	return len(h.relay.slots)
}

func (r *probeRelay) shutdown() {
	// Host lifetime is already canceled. The lock excludes new registrations.
	r.mu.Lock()
	streams := make([]network.Stream, 0, len(r.slots))
	for _, slot := range r.slots {
		streams = append(streams, slot.stream)
	}
	r.mu.Unlock()
	for _, s := range streams {
		_ = s.Reset()
	}
	r.active.Wait()
}

func put(w io.Writer, body []byte) error {
	if n, err := w.Write(body); err != nil || n != len(body) {
		return ErrProbe
	}
	return nil
}

// One proof followed by a FIN. Never allocate from a peer-provided length.
func readProof(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, provider.MaxProofBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > provider.MaxProofBytes {
		return nil, ErrProbe
	}
	return raw, nil
}

func (h *Host) register(ticket [32]byte, entry *slot) bool {
	r := &h.relay
	r.mu.Lock()
	defer r.mu.Unlock()
	if h.ctx.Err() != nil || len(r.slots) >= maxReservations || r.slots[ticket] != nil {
		return false
	}
	for _, prev := range r.slots {
		if prev.stream.Conn().RemotePeer() == entry.stream.Conn().RemotePeer() {
			return false
		}
	}
	r.slots[ticket] = entry
	r.active.Add(1)
	return true
}

// Provider sends client key, ticket and exclusive Unix-ms expiry. Its only
// remaining write is the signed answer. A reset releases the slot immediately.
func (h *Host) serveReserve(_ protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	var request [72]byte
	if !ok {
		return ErrDenied
	}
	if _, err := io.ReadFull(s, request[:]); err != nil {
		return ErrProbe
	}
	client, err := peerID(request[:32])
	ticket := [32]byte(request[32:64])
	expires := time.UnixMilli(int64(binary.BigEndian.Uint64(request[64:])))
	if err != nil || h.gate.peers[client] == nil || client == s.Conn().RemotePeer() ||
		ticket == [32]byte{} || !expires.After(time.Now()) || expires.After(time.Now().Add(MaxProbeTTL)) ||
		s.SetDeadline(expires) != nil {
		return ErrDenied
	}
	key, err := s.Conn().RemotePublicKey().Raw()
	if err != nil || len(key) != 32 {
		return ErrDenied
	}
	b := provider.ProbeBinding{Network: h.network, Client: [32]byte(request[:32]), Provider: [32]byte(key), Relay: [32]byte(h.contact.PublicKey), Ticket: ticket, ExpiresMS: expires.UnixMilli()}
	entry := &slot{stream: s, client: client, expires: expires, response: make(chan []byte, 1), ready: make(chan struct{}), binding: b}
	if !h.register(ticket, entry) {
		return ErrBusy
	}
	defer func() {
		h.relay.mu.Lock()
		delete(h.relay.slots, ticket)
		close(entry.response)
		h.relay.mu.Unlock()
		h.relay.active.Done()
	}()
	if put(s, []byte{1}) != nil {
		close(entry.ready)
		return ErrProbe
	}
	close(entry.ready)
	reply, err := readProof(s)
	if err != nil || !time.Now().Before(expires) {
		return ErrProbe
	}
	entry.response <- reply
	return nil
}

func (h *Host) claim(ticket [32]byte, s network.Stream) *slot {
	h.relay.mu.Lock()
	defer h.relay.mu.Unlock()
	entry := h.relay.slots[ticket]
	if entry == nil || entry.used || entry.client != s.Conn().RemotePeer() ||
		h.ctx.Err() != nil || !time.Now().Before(entry.expires) {
		return nil
	}
	entry.used = true
	return entry
}

func (h *Host) serveForward(_ protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	var ticket [32]byte
	if !ok {
		return ErrDenied
	}
	if _, err := io.ReadFull(s, ticket[:]); err != nil {
		return ErrProbe
	}
	raw, err := readProof(s)
	if err != nil {
		return err
	}
	entry := h.claim(ticket, s)
	if entry == nil {
		return ErrDenied
	}
	nonce, err := provider.VerifyChallenge(entry.binding, raw)
	if err != nil {
		_ = entry.stream.Reset()
		return ErrDenied
	}
	timer := time.NewTimer(min(probeTimeout, time.Until(entry.expires)))
	defer timer.Stop()
	select {
	case <-entry.ready:
	case <-h.ctx.Done():
		return ErrProbe
	case <-timer.C:
		_ = entry.stream.Reset()
		return ErrProbe
	}
	timeout := min(probeTimeout, time.Until(entry.expires))
	if timeout <= 0 || entry.stream.SetDeadline(time.Now().Add(timeout)) != nil ||
		put(entry.stream, raw) != nil || entry.stream.CloseWrite() != nil {
		_ = entry.stream.Reset()
		return ErrProbe
	}
	select {
	case reply := <-entry.response:
		if provider.VerifyAnswer(entry.binding, nonce, reply) != nil {
			return ErrProbe
		}
		return put(s, reply)
	case <-h.ctx.Done():
	case <-timer.C:
	}
	_ = entry.stream.Reset()
	return ErrProbe
}
