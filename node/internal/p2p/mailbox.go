//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"slices"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// One request per stream. The server nonce, action, opaque slot, client
// challenge and optional ciphertext are covered by the reply prefix.
const mailboxHeader = 32 + 1 + 32 + 32

func (h *Host) mailboxProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/mailbox/1.0.0")
}

// The maximum includes a fixed header or response binding. Require a FIN
// and bound memory even for an unterminated stream of single-byte writes.
func readMailboxFrame(r io.Reader, maximum int) ([]byte, error) {
	frame, err := io.ReadAll(io.LimitReader(r, int64(maximum)+1))
	if err != nil || len(frame) == 0 || len(frame) > maximum {
		return nil, ErrDenied
	}
	return frame[:len(frame):len(frame)], nil
}

func parseMailboxRequest(frame []byte, nonce [32]byte) (MailboxRequest, error) {
	if len(frame) < mailboxHeader || nonce == ([32]byte{}) || [32]byte(frame[:32]) != nonce {
		return MailboxRequest{}, ErrDenied
	}
	req := MailboxRequest{Action: MailboxAction(frame[32]), Slot: [32]byte(frame[33:65]),
		Challenge: [32]byte(frame[65:97]), Data: frame[mailboxHeader:]}
	if !req.Valid() || req.Challenge == nonce {
		return MailboxRequest{}, ErrDenied
	}
	return req, nil
}

func (h *Host) serveMailbox(pid protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || h.mailbox == nil || pid != h.mailboxProtocol() || h.ctx.Err() != nil {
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
	case h.mailboxInbound <- struct{}{}:
		defer func() { <-h.mailboxInbound }()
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
	frame, err := readMailboxFrame(s, mailboxHeader+mailboxMaxSubmission)
	if err != nil {
		return err
	}
	req, err := parseMailboxRequest(frame, nonce)
	if err != nil || ctx.Err() != nil {
		return ErrDenied
	}
	binding := sha256.Sum256(frame)
	reply, err := h.mailbox.ExchangeMailbox(ctx, bytes.Clone(key), req)
	if err != nil || !req.replyValid(len(reply)) || ctx.Err() != nil {
		return ErrDenied
	}
	return put(s, append(binding[:], reply...))
}

// ExchangeMailbox rechecks the local grant before dialing, before sending
// and before releasing the reply. The caller must verify signed receipts.
func (h *Host) ExchangeMailbox(parent context.Context, remote Contact, req MailboxRequest, authorize func(context.Context) error) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if h == nil || h.transport == nil || h.ctx.Err() != nil {
		return nil, ErrDisabled
	}
	if !req.Valid() || authorize == nil || ValidateContact(remote) != nil {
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
	remote = Contact{PublicKey: bytes.Clone(remote.PublicKey), Addrs: slices.Clone(remote.Addrs)}
	frame := make([]byte, mailboxHeader+len(req.Data))
	frame[32] = byte(req.Action)
	copy(frame[33:65], req.Slot[:])
	copy(frame[65:97], req.Challenge[:])
	copy(frame[mailboxHeader:], req.Data)
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	s, stop, err := h.openStream(ctx, remote, h.mailboxProtocol())
	if err != nil {
		return nil, probeError(ctx, err)
	}
	defer stop()
	succeeded := false
	defer func() {
		if succeeded {
			_ = s.Close()
		} else {
			_ = s.Reset()
		}
	}()
	if _, err := io.ReadFull(s, frame[:32]); err != nil || [32]byte(frame[:32]) == ([32]byte{}) || [32]byte(frame[:32]) == req.Challenge {
		return nil, probeError(ctx, ErrDenied)
	}
	binding := sha256.Sum256(frame)
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	if ctx.Err() != nil || put(s, frame) != nil || s.CloseWrite() != nil {
		return nil, probeError(ctx, ErrDenied)
	}
	reply, err := readMailboxFrame(s, sha256.Size+mailboxMaxSubmission)
	if err != nil || !req.replyValid(len(reply)-sha256.Size) || !bytes.Equal(reply[:sha256.Size], binding[:]) || ctx.Err() != nil {
		return nil, probeError(ctx, ErrDenied)
	}
	if err := authorize(ctx); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	succeeded = true
	return reply[sha256.Size:], nil
}
