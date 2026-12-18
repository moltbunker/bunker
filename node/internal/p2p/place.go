//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const (
	placeProtocol   protocol.ID = "/bunker/wasm/place/1.0.0"
	placeTimeout                = 20 * time.Second
	placeHeaderSize             = 5*32 + 1 + 4
	placeReplySize              = 32 + 1 + 4
	// PlaceMaxBody holds a signed release, or a part of a program with the
	// place it belongs to.
	PlaceMaxBody = 260 << 10
)

// PlaceService gives room to clones of agents that another computer
// deploys. The transport only says which invited peer is asking. The
// service checks every signed record itself, and whether that peer may
// change the place it names.
type PlaceService interface {
	Place(ctx context.Context, requester []byte, op uint8, body []byte) (status uint8, reply []byte, err error)
}

type placeHeader struct {
	Server, Client, Requester, Provider, Endpoint [32]byte
	Op                                            uint8
	Size                                          uint32
}

// One challenge, one fixed big-endian header and one body, then FIN. The
// reply repeats a digest of all of it, so it answers this request only.
func (h *Host) servePlace(pid protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || h.place == nil || h.network != "wasm" || h.ctx.Err() != nil || pid != placeProtocol {
		return ErrDenied
	}
	if allowed, _ := h.gate.InterceptUpgraded(s.Conn()); !allowed {
		return ErrDenied
	}
	key, err := s.Conn().RemotePublicKey().Raw()
	if err != nil || len(key) != ed25519.PublicKeySize {
		return ErrDenied
	}
	select {
	case h.placeInbound <- struct{}{}:
		defer func() { <-h.placeInbound }()
	default:
		return ErrBusy
	}
	start := s.Stat().Opened
	ep, err := h.gate.reach.Commitment(h.network, h.contact.PublicKey, h.contact.Addrs)
	var server [32]byte
	rand.Read(server[:])
	if err != nil || server == [32]byte{} || s.SetDeadline(start.Add(probeTimeout)) != nil || put(s, server[:]) != nil {
		return ErrDenied
	}
	var raw [placeHeaderSize]byte
	var w placeHeader
	if _, err := io.ReadFull(s, raw[:]); err != nil {
		return ErrDenied
	}
	if n, err := binary.Decode(raw[:], binary.BigEndian, &w); err != nil || n != len(raw) ||
		w.Server != server || w.Client == [32]byte{} || w.Client == server || w.Requester != [32]byte(key) ||
		w.Provider != [32]byte(h.contact.PublicKey) || w.Endpoint != ep || w.Op == 0 || w.Size > PlaceMaxBody {
		return ErrDenied
	}
	body, err := paperBody(s, w.Size, PlaceMaxBody)
	if err != nil || time.Since(start) >= probeTimeout {
		return ErrDenied
	}
	deadline := start.Add(placeTimeout)
	ctx, cancel := context.WithDeadline(h.ctx, deadline)
	defer cancel()
	if ctx.Err() != nil || s.SetDeadline(deadline) != nil {
		return ErrDenied
	}
	status, reply, err := h.place.Place(ctx, bytes.Clone(key), w.Op, body)
	if err != nil || len(reply) > PlaceMaxBody || ctx.Err() != nil || !time.Now().Before(deadline) {
		return ErrDenied
	}
	binding := listingBinding(pid, h.over(s.Conn()), append(raw[:], body...))
	frame := make([]byte, placeReplySize+len(reply))
	copy(frame, binding[:])
	frame[32] = status
	binary.BigEndian.PutUint32(frame[33:], uint32(len(reply)))
	copy(frame[placeReplySize:], reply)
	return put(s, frame)
}

// Place sends one request about a place to an invited node. The status and
// the reply are that node's word. The caller checks whatever it builds on.
func (h *Host) Place(parent context.Context, remote Contact, op uint8, body []byte) (uint8, []byte, error) {
	if err := parent.Err(); err != nil {
		return 0, nil, err
	}
	if h == nil || h.transport == nil || h.ctx.Err() != nil {
		return 0, nil, ErrDisabled
	}
	if h.network != "wasm" || op == 0 || len(body) > PlaceMaxBody || !h.Invited(remote.PublicKey) {
		return 0, nil, ErrDenied
	}
	ep, err := h.gate.reach.Commitment(h.network, remote.PublicKey, remote.Addrs)
	if err != nil {
		return 0, nil, ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return 0, nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(parent, placeTimeout)
	defer cancel()
	stopHost := context.AfterFunc(h.ctx, cancel)
	defer stopHost()
	// One call is one real attempt. A node that was off a moment ago may be
	// back, and the caller sets the pace.
	if id, err := peerID(remote.PublicKey); err == nil {
		h.forgive(id)
	}
	s, stop, err := h.openWide(ctx, remote, placeProtocol)
	if err != nil {
		return 0, nil, probeError(ctx, err)
	}
	defer stop()
	complete := false
	defer func() {
		if complete {
			_ = s.Close()
		} else {
			_ = s.Reset()
		}
	}()
	w := placeHeader{Requester: [32]byte(h.contact.PublicKey), Provider: [32]byte(remote.PublicKey), Endpoint: ep, Op: op, Size: uint32(len(body))}
	deadline, _ := ctx.Deadline()
	initial := time.Now().Add(probeTimeout)
	if deadline.Before(initial) {
		initial = deadline
	}
	if s.SetDeadline(initial) != nil {
		return 0, nil, ErrDenied
	}
	rand.Read(w.Client[:])
	if _, err := io.ReadFull(s, w.Server[:]); err != nil || w.Server == [32]byte{} || w.Client == [32]byte{} || w.Server == w.Client {
		return 0, nil, probeError(ctx, ErrDenied)
	}
	frame := make([]byte, placeHeaderSize, placeHeaderSize+len(body))
	if n, err := binary.Encode(frame, binary.BigEndian, w); err != nil || n != placeHeaderSize {
		return 0, nil, ErrDenied
	}
	frame = append(frame, body...)
	want := listingBinding(placeProtocol, h.over(s.Conn()), frame)
	if ctx.Err() != nil || h.ctx.Err() != nil || !time.Now().Before(initial) || put(s, frame) != nil || s.CloseWrite() != nil || s.SetDeadline(deadline) != nil {
		return 0, nil, probeError(ctx, ErrDenied)
	}
	var head [placeReplySize]byte
	if _, err := io.ReadFull(s, head[:]); err != nil || [32]byte(head[:32]) != want {
		return 0, nil, probeError(ctx, ErrDenied)
	}
	reply, err := paperBody(s, binary.BigEndian.Uint32(head[33:]), PlaceMaxBody)
	if err != nil || ctx.Err() != nil || h.ctx.Err() != nil || !time.Now().Before(deadline) {
		return 0, nil, probeError(ctx, ErrDenied)
	}
	complete = true
	return head[32], reply, nil
}
