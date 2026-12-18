//go:build darwin || linux

package p2p

import (
	"context"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
	multistream "github.com/multiformats/go-multistream"
)

// openStream bounds connect, negotiation and initial exchange. The
// caller resets the stream on cancellation until it is handed off or closed.
func (h *Host) openStream(ctx context.Context, remote Contact, pid protocol.ID) (network.Stream, func() bool, error) {
	id, err := peerID(remote.PublicKey)
	addrs, addrErr := parseAddresses(remote.Addrs, false)
	if err != nil || addrErr != nil || h.gate.peers[id] == nil {
		return nil, nil, ErrDenied
	}
	conn, err := h.connect(ctx, id, addrs)
	if err != nil || conn.RemotePeer() != id {
		return nil, nil, ErrProbe
	}
	return negotiateStream(ctx, conn, pid)
}

func negotiateStream(ctx context.Context, conn network.Conn, pid protocol.ID) (network.Stream, func() bool, error) {
	s, err := conn.NewStream(ctx)
	if err != nil {
		return nil, nil, ErrProbe
	}
	stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
	deadline, _ := ctx.Deadline()
	if s.SetDeadline(deadline) != nil || multistream.SelectProtoOrFail(pid, s) != nil || s.SetProtocol(pid) != nil {
		stop()
		_ = s.Reset()
		return nil, nil, ErrProbe
	}
	return s, stop, nil
}
