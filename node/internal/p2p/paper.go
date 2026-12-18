//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math"
	"time"

	"bunker.local/node/internal/runtime/paper"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const (
	paperTimeout    = 10 * time.Second
	paperHeaderSize = 8*32 + 8 + 1 + 4
	paperReplySize  = 32 + 4
	// Only a missing document uses this reserved length. It carries the
	// ordinary request binding and an immediate FIN with no body.
	paperDocumentMissing uint32 = math.MaxUint32
	// PaperExchangeOverhead counts the server challenge and fixed headers.
	// Transport encryption and multiplexing overhead are separate.
	PaperExchangeOverhead = 32 + paperHeaderSize + paperReplySize
)

// Big endian fixed fields followed by exactly Size bytes and FIN. The only
// route codes are 1 (search) and 2 (document). No guest protocol strings.
type paperHeader struct {
	Server, Client, Requester, Provider  [32]byte
	Agent, Release, Activation, Endpoint [32]byte
	Generation                           uint64
	Route                                uint8
	Size                                 uint32
}

func (h *Host) paperProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/app/paper-index/1.0.0")
}

func (r PaperRequest) matches(endpoint [32]byte) bool {
	return r.Agent != [32]byte{} && r.Release != [32]byte{} && r.Activation != [32]byte{} &&
		r.Endpoint != [32]byte{} && r.Endpoint == endpoint && r.Generation > 0 && r.Generation <= math.MaxInt64
}

// A successful reply echoes the digest of the exact request including both
// fresh nonces, both peer keys, route and payload. The authenticated channel
// protects the reply in flight. Its contents are still a provider claim.
func paperBinding(header, input []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("bunker/app/paper-index/reply/v1\x00"))
	h.Write(header)
	h.Write(input)
	return [32]byte(h.Sum(nil))
}

func paperBody(r io.Reader, size, limit uint32) ([]byte, error) {
	if size > limit {
		return nil, ErrDenied
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, ErrDenied
	}
	var extra [1]byte
	if n, err := r.Read(extra[:]); n != 0 || err != io.EOF {
		return nil, ErrDenied
	}
	return data, nil
}

func (h *Host) servePaper(pid protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || h.paper == nil || pid != h.paperProtocol() || h.ctx.Err() != nil {
		return ErrDenied
	}
	if allowed, _ := h.gate.InterceptUpgraded(s.Conn()); !allowed {
		return ErrDenied
	}
	requester, err := s.Conn().RemotePublicKey().Raw()
	if err != nil || len(requester) != 32 {
		return ErrDenied
	}
	select {
	case h.paperInbound <- struct{}{}:
		defer func() { <-h.paperInbound }()
	default:
		return ErrBusy
	}
	// The initial deadline set by receive covers negotiation, the server
	// nonce and the full input frame. Only a valid query gets worker time.
	var server [32]byte
	if _, err := rand.Read(server[:]); err != nil || server == [32]byte{} || put(s, server[:]) != nil {
		return ErrDenied
	}
	var raw [paperHeaderSize]byte
	if _, err := io.ReadFull(s, raw[:]); err != nil {
		return ErrDenied
	}
	var wire paperHeader
	if n, err := binary.Decode(raw[:], binary.BigEndian, &wire); err != nil || n != len(raw) || wire.Server != server ||
		wire.Client == [32]byte{} || wire.Client == server || !bytes.Equal(wire.Requester[:], requester) ||
		!bytes.Equal(wire.Provider[:], h.contact.PublicKey) {
		return ErrDenied
	}
	req := PaperRequest{Agent: wire.Agent, Release: wire.Release, Activation: wire.Activation, Endpoint: wire.Endpoint, Generation: wire.Generation}
	switch wire.Route {
	case 1:
		req.Route = "search"
	case 2:
		req.Route = "document"
	default:
		return ErrDenied
	}
	endpoint, err := ReadinessEndpoint(h.network, h.contact)
	if err != nil || !req.matches(endpoint) {
		return ErrDenied
	}
	req.Input, err = paperBody(s, wire.Size, paper.MaxInput)
	if err != nil || !paper.ValidInput(req.Route, req.Input) || time.Since(s.Stat().Opened) >= probeTimeout {
		return ErrDenied
	}
	ctx, cancel := context.WithDeadline(h.ctx, s.Stat().Opened.Add(paperTimeout))
	defer cancel()
	deadline, _ := ctx.Deadline()
	if ctx.Err() != nil || s.SetDeadline(deadline) != nil {
		return ErrDenied
	}
	binding := paperBinding(raw[:], req.Input)
	reply, err := h.paper.QueryPaper(ctx, bytes.Clone(requester), req)
	if req.Route == "document" && err == paper.ErrMissing && reply == nil && ctx.Err() == nil {
		var status [paperReplySize]byte
		copy(status[:], binding[:])
		binary.BigEndian.PutUint32(status[32:], paperDocumentMissing)
		return put(s, status[:])
	}
	if err != nil || reply == nil || len(reply) > paper.MaxReply || ctx.Err() != nil {
		return ErrDenied
	}
	frame := make([]byte, paperReplySize+len(reply))
	copy(frame, binding[:])
	binary.BigEndian.PutUint32(frame[32:], uint32(len(reply)))
	copy(frame[paperReplySize:], reply)
	if !paper.ValidReply(req.Route, frame[paperReplySize:]) || ctx.Err() != nil {
		return ErrDenied
	}
	return put(s, frame)
}

// QueryPaper is the low-level transport operation without a local policy.
// Callers relying on mutable application authority must use QueryPaperChecked.
func (h *Host) QueryPaper(parent context.Context, remote Contact, request PaperRequest) ([]byte, error) {
	return h.QueryPaperChecked(parent, remote, request, func(ctx context.Context) error { return ctx.Err() })
}

// QueryPaperChecked rechecks local authority synchronously after negotiation
// and the server challenge, immediately before sending the request frame. The
// caller must authorize the dial separately and respect the callback deadline.
// A document may return paper.ErrMissing. Both data and absence are provider
// claims subject to the same current authority and correctness checks.
func (h *Host) QueryPaperChecked(parent context.Context, remote Contact, request PaperRequest, authorize func(context.Context) error) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if authorize == nil {
		return nil, ErrDenied
	}
	if h == nil || h.transport == nil || h.ctx.Err() != nil {
		return nil, ErrDisabled
	}
	endpoint, err := ReadinessEndpoint(h.network, remote)
	if err != nil || !request.matches(endpoint) || !paper.ValidInput(request.Route, request.Input) {
		return nil, ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(parent, paperTimeout)
	defer cancel()
	stopHost := context.AfterFunc(h.ctx, cancel)
	defer stopHost()
	s, stop, err := h.openStream(ctx, remote, h.paperProtocol())
	if err != nil {
		return nil, probeError(ctx, err)
	}
	defer stop()
	reply, err := h.sendPaper(ctx, s, request, [32]byte(h.contact.PublicKey), [32]byte(remote.PublicKey), authorize)
	if (err != nil && err != paper.ErrMissing) || ctx.Err() != nil || h.ctx.Err() != nil {
		_ = s.Reset()
		return nil, probeError(ctx, ErrDenied)
	}
	_ = s.Close()
	if ctx.Err() != nil || h.ctx.Err() != nil {
		return nil, probeError(ctx, ErrDisabled)
	}
	return reply, err
}

func (h *Host) sendPaper(ctx context.Context, s network.Stream, req PaperRequest, requester, provider [32]byte, authorize func(context.Context) error) ([]byte, error) {
	deadline, _ := ctx.Deadline()
	initial := time.Now().Add(probeTimeout)
	if deadline.Before(initial) {
		initial = deadline
	}
	if s.SetDeadline(initial) != nil {
		return nil, ErrDenied
	}
	wire := paperHeader{
		Requester: requester, Provider: provider, Agent: req.Agent, Release: req.Release,
		Activation: req.Activation, Endpoint: req.Endpoint, Generation: req.Generation, Size: uint32(len(req.Input)),
	}
	switch req.Route {
	case "search":
		wire.Route = 1
	case "document":
		wire.Route = 2
	default:
		return nil, ErrDenied
	}
	if _, err := io.ReadFull(s, wire.Server[:]); err != nil || wire.Server == [32]byte{} {
		return nil, ErrDenied
	}
	if _, err := rand.Read(wire.Client[:]); err != nil || wire.Client == [32]byte{} || wire.Client == wire.Server {
		return nil, ErrDenied
	}
	frame := make([]byte, paperHeaderSize+len(req.Input))
	if n, err := binary.Encode(frame, binary.BigEndian, wire); err != nil || n != paperHeaderSize {
		return nil, ErrDenied
	}
	copy(frame[paperHeaderSize:], req.Input)
	binding := paperBinding(frame[:paperHeaderSize], frame[paperHeaderSize:])
	// No request bytes (including route or authority identifiers) have
	// crossed the stream yet. Never serialize a local denial or its reason.
	check, cancel := context.WithDeadline(ctx, initial)
	defer cancel()
	if check.Err() != nil || h.ctx.Err() != nil || authorize(check) != nil ||
		check.Err() != nil || h.ctx.Err() != nil || !time.Now().Before(initial) {
		return nil, ErrDenied
	}
	if put(s, frame) != nil || s.CloseWrite() != nil || s.SetDeadline(deadline) != nil {
		return nil, ErrDenied
	}
	var header [paperReplySize]byte
	if _, err := io.ReadFull(s, header[:]); err != nil || !bytes.Equal(header[:32], binding[:]) {
		return nil, ErrDenied
	}
	size := binary.BigEndian.Uint32(header[32:])
	if size == paperDocumentMissing && req.Route == "document" {
		if _, err := paperBody(s, 0, 0); err != nil || ctx.Err() != nil {
			return nil, ErrDenied
		}
		return nil, paper.ErrMissing
	}
	reply, err := paperBody(s, size, paper.MaxReply)
	if err != nil || !paper.ValidReply(req.Route, reply) {
		return nil, ErrDenied
	}
	return reply, nil
}
