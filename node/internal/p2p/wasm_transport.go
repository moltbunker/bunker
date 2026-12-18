//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"regexp"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const (
	wasmReadyProtocol protocol.ID = "/bunker/wasm/ready/1.0.0"
	wasmQueryProtocol protocol.ID = "/bunker/wasm/query/1.0.0"
	wasmTimeout                   = 10 * time.Second
	wasmHeaderSize                = 7*32 + 1 + 2 + 4
	wasmReplySize                 = 32 + 4
	wasmMaxApproval               = 1024
	wasmMaxRoute                  = 63
	wasmMaxInput                  = 256 << 10
	wasmMaxOutput                 = 256 << 10
	wasmMaxBody                   = wasmMaxRoute + wasmMaxApproval + wasmMaxInput
	// WasmIncludedOutput is the reply size that every exchange pays for.
	WasmIncludedOutput = 64 << 10
	// WasmExchangeBytes counts the challenge, a complete request frame and
	// a reply of up to WasmIncludedOutput. A provider charges the rest of a
	// larger reply separately. Transport encryption and multiplexing
	// overhead are separate.
	WasmExchangeBytes = 32 + wasmHeaderSize + wasmMaxBody + wasmReplySize + WasmIncludedOutput
)

var wasmRoute = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

func (q WasmRequest) valid(pid protocol.ID) bool {
	if q.Release == [32]byte{} {
		return false
	}
	switch pid {
	case wasmReadyProtocol:
		return q.Activation == [32]byte{} && q.Route == "" && len(q.Approval) == 0 && len(q.Input) == 0
	case wasmQueryProtocol:
		return q.Activation != [32]byte{} && len(q.Route) <= wasmMaxRoute && wasmRoute.MatchString(q.Route) &&
			len(q.Approval) > 0 && len(q.Approval) <= wasmMaxApproval && len(q.Input) <= wasmMaxInput
	}
	return false
}

func validWasmReply(pid protocol.ID, n uint32) bool {
	return pid == wasmReadyProtocol && n > 0 && n <= wasmMaxApproval ||
		pid == wasmQueryProtocol && n <= wasmMaxOutput
}

// Fixed big-endian header, route, activation approval, input, FIN. The
// readiness protocol has the same header but carries no activation or body.
func readWasmFrame(r io.Reader, pid protocol.ID, transport string, server, requester, provider, endpoint [32]byte) (WasmRequest, [32]byte, error) {
	var raw [wasmHeaderSize]byte
	var w wasmHeader
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return WasmRequest{}, [32]byte{}, ErrDenied
	}
	if n, err := binary.Decode(raw[:], binary.BigEndian, &w); err != nil || n != len(raw) ||
		w.Server != server || w.Client == [32]byte{} || w.Client == server ||
		w.Requester != requester || w.Provider != provider || w.Endpoint != endpoint ||
		w.RouteSize > wasmMaxRoute || w.ApprovalSize > wasmMaxApproval || w.InputSize > wasmMaxInput ||
		(pid == wasmReadyProtocol && (w.RouteSize != 0 || w.ApprovalSize != 0 || w.InputSize != 0)) {
		return WasmRequest{}, [32]byte{}, ErrDenied
	}
	a := uint32(w.RouteSize)
	b := a + uint32(w.ApprovalSize)
	body, err := paperBody(r, b+w.InputSize, wasmMaxBody)
	if err != nil {
		return WasmRequest{}, [32]byte{}, ErrDenied
	}
	q := WasmRequest{Release: w.Release, Activation: w.Activation, Route: string(body[:a]), Approval: body[a:b:b], Input: body[b:]}
	if !q.valid(pid) {
		return WasmRequest{}, [32]byte{}, ErrDenied
	}
	return q, listingBinding(pid, transport, append(raw[:], body...)), nil
}

func (h *Host) serveWasm(pid protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || h.wasm == nil || h.network != "wasm" || h.ctx.Err() != nil || (pid != wasmReadyProtocol && pid != wasmQueryProtocol) {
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
	case h.wasmInbound <- struct{}{}:
		defer func() { <-h.wasmInbound }()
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
	req, binding, err := readWasmFrame(s, pid, h.over(s.Conn()), server, [32]byte(key), [32]byte(h.contact.PublicKey), ep)
	if err != nil || time.Since(start) >= probeTimeout {
		return ErrDenied
	}
	deadline := start.Add(wasmTimeout)
	ctx, cancel := context.WithDeadline(context.WithValue(h.ctx, exchangeID{}, binding), deadline)
	defer cancel()
	if ctx.Err() != nil || s.SetDeadline(deadline) != nil {
		return ErrDenied
	}
	var reply []byte
	if pid == wasmReadyProtocol {
		reply, err = h.wasm.WasmReady(ctx, bytes.Clone(key), req.Release)
	} else {
		reply, err = h.wasm.WasmQuery(ctx, bytes.Clone(key), req)
	}
	if err != nil || reply == nil || len(reply) > wasmMaxOutput || !validWasmReply(pid, uint32(len(reply))) || ctx.Err() != nil || !time.Now().Before(deadline) {
		return ErrDenied
	}
	frame := make([]byte, wasmReplySize+len(reply))
	copy(frame, binding[:])
	binary.BigEndian.PutUint32(frame[32:], uint32(len(reply)))
	copy(frame[wasmReplySize:], reply)
	return put(s, frame)
}

// FetchWasmReady returns a provider claim. The caller must independently
// verify the signature, deployment scope, release and freshness.
func (h *Host) FetchWasmReady(ctx context.Context, remote Contact, release [32]byte) ([]byte, error) {
	return h.exchangeWasm(ctx, remote, wasmReadyProtocol, WasmRequest{Release: release})
}

// QueryWasm sends one public request. A transcript-bound response is a
// provider claim, never proof that the provider executed the application.
func (h *Host) QueryWasm(ctx context.Context, remote Contact, q WasmRequest) ([]byte, error) {
	return h.exchangeWasm(ctx, remote, wasmQueryProtocol, q)
}

func (h *Host) exchangeWasm(parent context.Context, remote Contact, pid protocol.ID, q WasmRequest) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if h == nil || h.transport == nil || h.ctx.Err() != nil {
		return nil, ErrDisabled
	}
	if h.network != "wasm" || !q.valid(pid) || len(remote.Addrs) != 1 || !h.Invited(remote.PublicKey) {
		return nil, ErrDenied
	}
	ep, err := h.gate.reach.Commitment(h.network, remote.PublicKey, remote.Addrs)
	if err != nil {
		return nil, ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(parent, wasmTimeout)
	defer cancel()
	stopHost := context.AfterFunc(h.ctx, cancel)
	defer stopHost()
	s, stop, err := h.openWide(ctx, remote, pid)
	if err != nil {
		return nil, probeError(ctx, err)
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
	w := wasmHeader{
		Requester: [32]byte(h.contact.PublicKey), Provider: [32]byte(remote.PublicKey), Endpoint: ep,
		Release: q.Release, Activation: q.Activation, RouteSize: uint8(len(q.Route)), ApprovalSize: uint16(len(q.Approval)), InputSize: uint32(len(q.Input)),
	}
	deadline, _ := ctx.Deadline()
	initial := time.Now().Add(probeTimeout)
	if deadline.Before(initial) {
		initial = deadline
	}
	if s.SetDeadline(initial) != nil {
		return nil, ErrDenied
	}
	rand.Read(w.Client[:])
	if _, err := io.ReadFull(s, w.Server[:]); err != nil || w.Server == [32]byte{} || w.Client == [32]byte{} || w.Server == w.Client {
		return nil, probeError(ctx, ErrDenied)
	}
	frame := make([]byte, wasmHeaderSize, wasmHeaderSize+len(q.Route)+len(q.Approval)+len(q.Input))
	if n, err := binary.Encode(frame, binary.BigEndian, w); err != nil || n != wasmHeaderSize {
		return nil, ErrDenied
	}
	frame = append(frame, q.Route...)
	frame = append(frame, q.Approval...)
	frame = append(frame, q.Input...)
	want := listingBinding(pid, h.over(s.Conn()), frame)
	if note, ok := ctx.Value(exchangeNote{}).(*[32]byte); ok {
		*note = want
	}
	if ctx.Err() != nil || h.ctx.Err() != nil || !time.Now().Before(initial) || put(s, frame) != nil || s.CloseWrite() != nil || s.SetDeadline(deadline) != nil {
		return nil, probeError(ctx, ErrDenied)
	}
	var reply [wasmReplySize]byte
	if _, err := io.ReadFull(s, reply[:]); err != nil || [32]byte(reply[:32]) != want {
		return nil, probeError(ctx, ErrDenied)
	}
	n := binary.BigEndian.Uint32(reply[32:])
	if !validWasmReply(pid, n) {
		return nil, ErrDenied
	}
	body, err := paperBody(s, n, wasmMaxOutput)
	if err != nil || ctx.Err() != nil || h.ctx.Err() != nil || !time.Now().Before(deadline) {
		return nil, probeError(ctx, ErrDenied)
	}
	complete = true
	return body, nil
}

type (
	exchangeNote struct{}
	exchangeID   struct{}
)

// NoteExchange makes the next request under ctx write down the ID of its
// exchange, as soon as the request is formed. Both ends compute that ID from
// what they send each other, and it is different for every exchange.
func NoteExchange(ctx context.Context, id *[32]byte) context.Context {
	return context.WithValue(ctx, exchangeNote{}, id)
}

// Exchange is the ID of the exchange that the service under ctx answers.
func Exchange(ctx context.Context) ([32]byte, bool) {
	id, ok := ctx.Value(exchangeID{}).([32]byte)
	return id, ok
}
