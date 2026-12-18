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
	MaxWatchBytes = 12 << 10
	watchHeader   = 4*32 + 4
)

func (h *Host) watchProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/paper-watch/1.0.0")
}

// A submission is server nonce, client nonce, authenticated sender and
// receiver keys, a big-endian size, exactly one opaque report and FIN.
// Require both identities before passing anything to the local reader.
func (h *Host) serveWatch(pid protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || h.watch == nil || pid != h.watchProtocol() || h.ctx.Err() != nil {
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
	case h.watchInbound <- struct{}{}:
		defer func() { <-h.watchInbound }()
	default:
		return ErrBusy
	}
	deadline := s.Stat().Opened.Add(probeTimeout)
	ctx, cancel := context.WithDeadline(h.ctx, deadline)
	defer cancel()
	var nonce [32]byte
	rand.Read(nonce[:])
	if nonce == [32]byte{} || ctx.Err() != nil || s.SetDeadline(deadline) != nil || put(s, nonce[:]) != nil {
		return ErrDenied
	}
	var header [watchHeader]byte
	if _, err := io.ReadFull(s, header[:]); err != nil || [32]byte(header[:32]) != nonce ||
		[32]byte(header[32:64]) == [32]byte{} || [32]byte(header[32:64]) == nonce ||
		!bytes.Equal(header[64:96], key) || !bytes.Equal(header[96:128], h.contact.PublicKey) {
		return ErrDenied
	}
	report, err := paperBody(s, binary.BigEndian.Uint32(header[128:]), MaxWatchBytes)
	if err != nil || len(report) == 0 || ctx.Err() != nil || !time.Now().Before(deadline) {
		return ErrDenied
	}
	binding := listingBinding(pid, s.Conn().ConnState().Transport, append(header[:], report...))
	if h.watch(ctx, bytes.Clone(key), report) != nil || ctx.Err() != nil {
		return ErrDenied
	}
	return put(s, binding[:])
}

// SendWatch delivers one report to an invited listener. Its acknowledgement
// binds this exchange only. The reader decides whether the evidence is useful.
func (h *Host) SendWatch(parent context.Context, remote Contact, report []byte) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if h == nil || h.transport == nil || h.ctx.Err() != nil {
		return ErrDisabled
	}
	if len(report) == 0 || len(report) > MaxWatchBytes || ValidateContact(remote) != nil || !h.Invited(remote.PublicKey) {
		return ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return ErrBusy
	}
	ctx, cancel := context.WithTimeout(parent, probeTimeout)
	defer cancel()
	stopHost := context.AfterFunc(h.ctx, cancel)
	defer stopHost()

	frame := make([]byte, watchHeader+len(report))
	rand.Read(frame[32:64])
	copy(frame[64:96], h.contact.PublicKey)
	copy(frame[96:128], remote.PublicKey)
	binary.BigEndian.PutUint32(frame[128:watchHeader], uint32(len(report)))
	copy(frame[watchHeader:], report)
	pid := h.watchProtocol()
	s, stop, err := h.openStream(ctx, remote, pid)
	if err != nil {
		return probeError(ctx, err)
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
	if _, err := io.ReadFull(s, frame[:32]); err != nil || [32]byte(frame[:32]) == [32]byte{} ||
		[32]byte(frame[32:64]) == [32]byte{} || bytes.Equal(frame[:32], frame[32:64]) ||
		ctx.Err() != nil || h.ctx.Err() != nil || put(s, frame) != nil || s.CloseWrite() != nil {
		return probeError(ctx, ErrDenied)
	}
	want := listingBinding(pid, s.Conn().ConnState().Transport, frame)
	got, err := readBlock(s)
	deadline, _ := ctx.Deadline()
	if err != nil || got != want || !time.Now().Before(deadline) || ctx.Err() != nil || h.ctx.Err() != nil {
		return probeError(ctx, ErrDenied)
	}
	complete = true
	return nil
}
