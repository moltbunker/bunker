//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// One bounded chunk per authenticated stream. The response is bound to
// both a server nonce and the complete request including the client nonce.
const backupHeader = 32 + 1 + 32 + 32 + 4

func (h *Host) backupProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/checkpoint/1.0.0")
}

func (h *Host) serveBackup(pid protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || h.backup == nil || pid != h.backupProtocol() || h.ctx.Err() != nil {
		return ErrDenied
	}
	if allowed, _ := h.gate.InterceptUpgraded(s.Conn()); !allowed {
		return ErrDenied
	}
	key, err := s.Conn().RemotePublicKey().Raw()
	if err != nil || len(key) != 32 {
		return ErrDenied
	}
	select {
	case h.backupInbound <- struct{}{}:
		defer func() { <-h.backupInbound }()
	default:
		return ErrBusy
	}
	ctx, cancel := context.WithDeadline(h.ctx, s.Stat().Opened.Add(probeTimeout))
	defer cancel()
	var nonce [32]byte
	rand.Read(nonce[:])
	if nonce == ([32]byte{}) || ctx.Err() != nil || put(s, nonce[:]) != nil {
		return ErrDenied
	}
	frame, err := io.ReadAll(io.LimitReader(s, backupHeader+BackupChunkSize+1))
	if err != nil || len(frame) < backupHeader || len(frame) > backupHeader+BackupChunkSize ||
		[32]byte(frame[:32]) != nonce || ctx.Err() != nil {
		return ErrDenied
	}
	req := BackupRequest{Action: BackupAction(frame[32]), Hold: [32]byte(frame[33:65]), Challenge: [32]byte(frame[65:97]),
		Offset: binary.BigEndian.Uint32(frame[97:101]), Data: frame[backupHeader:]}
	if !req.Valid() || req.Challenge == nonce {
		return ErrDenied
	}
	binding := sha256.Sum256(frame)
	reply, err := h.backup.ExchangeBackup(ctx, bytes.Clone(key), req)
	if err != nil || !req.replyValid(len(reply)) || ctx.Err() != nil {
		return ErrDenied
	}
	return put(s, append(binding[:], reply...))
}

// ExchangeBackup rechecks local approval just before releasing one frame.
// The backup controller verifies the opaque object and retention claim.
func (h *Host) ExchangeBackup(parent context.Context, remote Contact, req BackupRequest, authorize func(context.Context) error) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if h == nil || h.transport == nil || h.ctx.Err() != nil {
		return nil, ErrDisabled
	}
	if !req.Valid() || authorize == nil {
		return nil, ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(parent, probeTimeout)
	defer cancel()
	stopHost := context.AfterFunc(h.ctx, cancel)
	defer stopHost()
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	s, stop, err := h.openStream(ctx, remote, h.backupProtocol())
	if err != nil {
		return nil, probeError(ctx, err)
	}
	defer stop()
	succeeded := false
	defer func() {
		if !succeeded {
			_ = s.Reset()
		} else {
			_ = s.Close()
		}
	}()
	frame := make([]byte, backupHeader+len(req.Data))
	if _, err := io.ReadFull(s, frame[:32]); err != nil || [32]byte(frame[:32]) == ([32]byte{}) || [32]byte(frame[:32]) == req.Challenge {
		return nil, probeError(ctx, ErrDenied)
	}
	frame[32] = byte(req.Action)
	copy(frame[33:65], req.Hold[:])
	copy(frame[65:97], req.Challenge[:])
	binary.BigEndian.PutUint32(frame[97:101], req.Offset)
	copy(frame[backupHeader:], req.Data)
	binding := sha256.Sum256(frame)
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	if ctx.Err() != nil || put(s, frame) != nil || s.CloseWrite() != nil {
		return nil, probeError(ctx, ErrDenied)
	}
	reply, err := io.ReadAll(io.LimitReader(s, 32+BackupChunkSize+1))
	if err != nil || !req.replyValid(len(reply)-32) || !bytes.Equal(reply[:32], binding[:]) || ctx.Err() != nil {
		return nil, probeError(ctx, ErrDenied)
	}
	succeeded = true
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	return reply[32:], nil
}
