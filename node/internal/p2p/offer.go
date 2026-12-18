//go:build darwin || linux

package p2p

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

func (h *Host) offerProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/provider-offer/1.0.0")
}

// Only an authenticated invited peer can request one fresh signed resource
// hint. The requester cannot choose any terms or the signature domain.
func (h *Host) serveOffer(pid protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || pid != h.offerProtocol() || h.ctx.Err() != nil {
		return ErrDenied
	}
	requester, err := s.Conn().RemotePublicKey().Raw()
	if err != nil {
		return ErrDenied
	}
	nonce, err := readBlock(s)
	if err != nil {
		return err
	}
	o, err := h.advertiser.Issue(h.ctx, requester, nonce)
	if err != nil || len(o.Envelope) > peer.MaxOfferBytes {
		return provider.ErrUnavailable
	}
	return put(s, o.Envelope)
}

func (h *Host) QueryOffer(parent context.Context, remote Contact) (provider.SignedOffer, error) {
	return h.queryOffer(parent, remote, nil)
}

// QueryLeaseOffer is for an authorized selection with no journaled proposal.
// A provider can reset the stream while its own installation is rechecked.
// Bound fresh challenges by one call slot and one original exchange timeout.
// Never retry a received envelope, a dial failure or a lease submission.
func (h *Host) QueryLeaseOffer(ctx context.Context, remote Contact, recheck func(context.Context) error) (provider.SignedOffer, error) {
	if recheck == nil {
		return provider.SignedOffer{}, ErrDenied
	}
	return h.queryOffer(ctx, remote, recheck)
}

var errOfferReset = errors.New("provider offer stream closed without a response")

// Libp2p exposes both connection and stream failures through ErrReset.
// Only an ordinary remote stream reset (or the uncoded yamux equivalent)
// can stand for a temporarily unavailable offer. Preserve every explicit
// policy, rate limit, connection and timeout failure.
func emptyOfferReset(n int, err error) bool {
	if n != 0 || !errors.Is(err, network.ErrReset) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	var conn *network.ConnError
	if errors.As(err, &conn) {
		return false
	}
	var stream *network.StreamError
	if errors.As(err, &stream) {
		return stream.Remote && stream.ErrorCode == network.StreamNoError
	}
	return true
}

func (h *Host) queryOffer(parent context.Context, remote Contact, recheck func(context.Context) error) (provider.SignedOffer, error) {
	var zero provider.SignedOffer
	if err := parent.Err(); err != nil {
		return zero, err
	}
	if h.transport == nil || h.ctx.Err() != nil {
		return zero, ErrDisabled
	}
	if !h.advertiser.Mode().CanAuthor() {
		return zero, ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return zero, ErrBusy
	}
	ctx, cancel := context.WithTimeout(parent, probeTimeout)
	defer cancel()
	stopHost := context.AfterFunc(h.ctx, cancel)
	defer stopHost()
	if ValidateContact(remote) != nil {
		return zero, ErrDenied
	}
	remote = Contact{PublicKey: slices.Clone(remote.PublicKey), Addrs: slices.Clone(remote.Addrs)}
	for attempt := 0; ; attempt++ {
		offer, err := h.offerOnce(ctx, remote)
		if err != errOfferReset {
			return offer, err
		}
		if recheck == nil || attempt == 3 {
			return zero, probeError(ctx, provider.ErrUnavailable)
		}
		select {
		case <-ctx.Done():
			return zero, ctx.Err()
		case <-time.After((300 * time.Millisecond) << attempt):
		}
		if err := recheck(ctx); err != nil {
			return zero, err
		}
		if err := ctx.Err(); err != nil {
			return zero, err
		}
	}
}

func (h *Host) offerOnce(ctx context.Context, remote Contact) (provider.SignedOffer, error) {
	var zero provider.SignedOffer
	s, stop, err := h.openStream(ctx, remote, h.offerProtocol())
	if err != nil {
		return zero, probeError(ctx, err)
	}
	defer stop()
	ok := false
	defer func() {
		if ok {
			_ = s.Close()
		} else {
			_ = s.Reset()
		}
	}()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return zero, err
	}
	if put(s, nonce[:]) != nil || s.CloseWrite() != nil {
		return zero, probeError(ctx, provider.ErrUnavailable)
	}
	raw, err := io.ReadAll(io.LimitReader(s, peer.MaxOfferBytes+1))
	if emptyOfferReset(len(raw), err) && !s.Conn().IsClosed() {
		return zero, probeError(ctx, errOfferReset)
	}
	if err != nil || len(raw) > peer.MaxOfferBytes {
		return zero, probeError(ctx, provider.ErrUnavailable)
	}
	result, err := provider.Verify(raw, h.network, remote.PublicKey, h.contact.PublicKey, nonce, time.Now())
	if err != nil || ctx.Err() != nil {
		return zero, probeError(ctx, provider.ErrUnavailable)
	}
	ok = true
	return result, nil
}
