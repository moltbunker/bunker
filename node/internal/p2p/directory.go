//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

func (h *Host) directoryProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/paper-directory/1.0.0")
}

func (h *Host) serveDirectory(pid protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || h.directory == nil || pid != h.directoryProtocol() || h.ctx.Err() != nil {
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
	case h.directoryInbound <- struct{}{}:
		defer func() { <-h.directoryInbound }()
	default:
		return ErrBusy
	}
	// A directory read has no worker budget. Retain the three-second
	// negotiation deadline for the entire lookup, including the callback.
	ctx, cancel := context.WithDeadline(h.ctx, s.Stat().Opened.Add(probeTimeout))
	defer cancel()
	deadline, _ := ctx.Deadline()
	var server [32]byte
	if ctx.Err() != nil || s.SetDeadline(deadline) != nil {
		return ErrDenied
	}
	if _, err := rand.Read(server[:]); err != nil || server == [32]byte{} || put(s, server[:]) != nil {
		return ErrDenied
	}
	raw, err := paperBody(s, listingRequestSize, listingRequestSize)
	if err != nil {
		return ErrDenied
	}
	var req listingRequest
	if n, err := binary.Decode(raw, binary.BigEndian, &req); err != nil || n != len(raw) || req.Server != server ||
		req.Client == [32]byte{} || req.Client == server || !bytes.Equal(req.Requester[:], requester) ||
		!bytes.Equal(req.Provider[:], h.contact.PublicKey) || !req.Key.valid() || ctx.Err() != nil {
		return ErrDenied
	}
	binding := listingBinding(pid, s.Conn().ConnState().Transport, raw)
	listing, err := h.directory.LookupPaper(ctx, bytes.Clone(requester), req.Key)
	if err != nil || ctx.Err() != nil {
		return ErrDenied
	}
	frame, err := encodeListing(req.Key, binding, listing)
	if err != nil || ctx.Err() != nil {
		return ErrDenied
	}
	return put(s, frame)
}

// LookupPaper is the low-level directory lookup without a local policy.
// Callers relying on mutable application authority must use LookupPaperChecked.
func (h *Host) LookupPaper(parent context.Context, remote Contact, key PaperKey) (PaperListing, error) {
	return h.LookupPaperChecked(parent, remote, key, func(ctx context.Context) error { return ctx.Err() })
}

// LookupPaperChecked rechecks authority after the server challenge, just
// before transmitting the requested identifiers. The caller must authorize
// the dial separately and respect the synchronous callback's deadline.
// Returned contacts do not grant new invitations or initiate connections.
func (h *Host) LookupPaperChecked(parent context.Context, remote Contact, key PaperKey, authorize func(context.Context) error) (PaperListing, error) {
	return h.lookupPaperChecked(parent, remote, key, authorize, false)
}

// LookupScheduledPaperChecked also accepts the four-contact response.
// The caller must independently verify the signed schedule, including
// the clock uncertainty bound, before dispatching application requests.
func (h *Host) LookupScheduledPaperChecked(parent context.Context, remote Contact, key PaperKey, authorize func(context.Context) error) (PaperListing, error) {
	return h.lookupPaperChecked(parent, remote, key, authorize, true)
}

func (h *Host) lookupPaperChecked(parent context.Context, remote Contact, key PaperKey, authorize func(context.Context) error, standby bool) (PaperListing, error) {
	if err := parent.Err(); err != nil {
		return PaperListing{}, err
	}
	if authorize == nil {
		return PaperListing{}, ErrDenied
	}
	if h == nil || h.transport == nil || h.ctx.Err() != nil {
		return PaperListing{}, ErrDisabled
	}
	if !key.valid() {
		return PaperListing{}, ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return PaperListing{}, ErrBusy
	}
	ctx, cancel := context.WithTimeout(parent, probeTimeout)
	defer cancel()
	stopHost := context.AfterFunc(h.ctx, cancel)
	defer stopHost()
	pid := h.directoryProtocol()
	s, stop, err := h.openStream(ctx, remote, pid)
	if err != nil {
		return PaperListing{}, probeError(ctx, err)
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
	req := listingRequest{Key: key, Requester: [32]byte(h.contact.PublicKey), Provider: [32]byte(remote.PublicKey)}
	if _, err := io.ReadFull(s, req.Server[:]); err != nil || req.Server == [32]byte{} {
		return PaperListing{}, probeError(ctx, ErrDenied)
	}
	if _, err := rand.Read(req.Client[:]); err != nil || req.Client == [32]byte{} || req.Client == req.Server {
		return PaperListing{}, ErrDenied
	}
	var raw [listingRequestSize]byte
	if n, err := binary.Encode(raw[:], binary.BigEndian, req); err != nil || n != len(raw) {
		return PaperListing{}, probeError(ctx, ErrDenied)
	}
	// Refusal resets the stream without sending any part of the frame or
	// exposing the local policy error to the peer.
	deadline, _ := ctx.Deadline()
	if ctx.Err() != nil || h.ctx.Err() != nil || authorize(ctx) != nil ||
		ctx.Err() != nil || h.ctx.Err() != nil || !time.Now().Before(deadline) {
		return PaperListing{}, probeError(ctx, ErrDenied)
	}
	if put(s, raw[:]) != nil || s.CloseWrite() != nil {
		return PaperListing{}, probeError(ctx, ErrDenied)
	}
	binding := listingBinding(pid, s.Conn().ConnState().Transport, raw[:])
	listing, err := readListing(s, key, binding)
	if err != nil || !standby && len(listing.Contacts) != 3 || ctx.Err() != nil || h.ctx.Err() != nil {
		return PaperListing{}, probeError(ctx, ErrDenied)
	}
	complete = true
	return listing, nil
}
