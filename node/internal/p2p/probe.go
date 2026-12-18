//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/proto"
	ma "github.com/multiformats/go-multiaddr"
	multistream "github.com/multiformats/go-multistream"
)

const probeTimeout = 3 * time.Second

// readBlock requires one complete challenge or response and a write-side FIN.
// A sender cannot append a second request or keep the stream open indefinitely.
func readBlock(r io.Reader) ([32]byte, error) {
	var block [32]byte
	if _, err := io.ReadFull(r, block[:]); err != nil {
		return block, ErrProbe
	}
	var extra [1]byte
	if n, err := r.Read(extra[:]); n != 0 || err != io.EOF {
		return block, ErrProbe
	}
	return block, nil
}

func (h *Host) response(challenge [32]byte) [32]byte {
	return sha256.Sum256(append([]byte(string(h.probe)+"\x00response\x00"), challenge[:]...))
}

func (h *Host) answer(id protocol.ID, rw io.ReadWriteCloser) error {
	if id != h.probe || h.ctx.Err() != nil {
		return ErrProbe
	}
	challenge, err := readBlock(rw)
	if err != nil {
		return err
	}
	hash := h.response(challenge)
	if n, err := rw.Write(hash[:]); err != nil || n != len(hash) {
		return ErrProbe
	}
	h.received.Add(1)
	return nil
}

// Start the deadline before multistream-select. BlankHost's default handler
// has no deadline during negotiation, so the daemon dispatches streams here.
func (h *Host) receive(s network.Stream) {
	reject := func() { h.gate.rejected.Add(1); _ = s.Reset() }
	remote := s.Conn().RemotePeer()
	invited, point := h.gate.peers[remote] != nil, h.gate.points[remote] != nil
	if h.ctx.Err() != nil || (!invited && !point && !h.gate.meet) ||
		s.SetDeadline(time.Now().Add(probeTimeout)) != nil {
		reject()
		return
	}
	pid, handle, err := h.transport.Mux().Negotiate(s)
	if err != nil || s.SetProtocol(pid) != nil {
		reject()
		return
	}
	// A meeting point's stream and a call a point brings outlive this
	// function, and their handlers set their own deadlines. The first is
	// only registered on a meeting point. The second is only taken from a
	// listed point.
	if longLived(string(pid)) {
		if (pid == circuit.ProtoIDv2Stop && !point) || s.SetDeadline(time.Time{}) != nil || handle(pid, s) != nil {
			reject()
		}
		return
	}
	// Everything else is for invited peers. Being a point, or a caller at a
	// meeting point, opens none of it, except that a meeting point tells
	// any caller where it sees them.
	if (!invited && !(h.gate.meet && pid == h.seenProtocol())) || handle(pid, s) != nil {
		reject()
		return
	}
	_ = s.Close()
}

func (h *Host) connect(ctx context.Context, id peer.ID, addrs []ma.Multiaddr) (network.Conn, error) {
	return h.reach(ctx, id, addrs, false)
}

// reach dials the given addresses and nothing else. With through set they
// are the ways by a meeting point, which take longer and whose connection is
// bounded by the point, so the caller has to ask for one.
func (h *Host) reach(ctx context.Context, id peer.ID, addrs []ma.Multiaddr, through bool) (network.Conn, error) {
	token := h.gate.peers[id]
	select {
	case token <- struct{}{}:
		defer func() { <-token }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Only use the explicitly supplied addresses on a new dial. The swarm's
	// dial ranker prefers QUIC and races a delayed authenticated TCP attempt.
	store := h.transport.Peerstore()
	store.ClearAddrs(id)
	ttl := probeTimeout
	if through {
		ttl = throughTimeout
		// One call is one real attempt. A point that was off a moment ago
		// may be back, and the caller sets the pace.
		h.forgive(id)
		ctx = network.WithAllowLimitedConn(network.WithDialPeerTimeout(ctx, throughTimeout), "asked for a meeting point")
	}
	store.AddAddrs(id, addrs, ttl)
	defer store.ClearAddrs(id)
	conn, err := h.transport.Network().DialPeer(ctx, id)
	if err != nil {
		return nil, err
	}
	// A caller that asked for a meeting point takes any connection the gate
	// admitted to this pinned peer. It claimed no address for the peer.
	if through {
		return conn, nil
	}
	// The swarm can reuse a live connection without consulting the peerstore.
	// An older endpoint cannot establish reachability of a new signed route.
	for _, addr := range addrs {
		if conn.RemoteMultiaddr().Equal(addr) {
			return conn, nil
		}
	}
	return nil, ErrDenied
}

// Probe confirms transport identity and support for this network's fixed
// protocol. It proves neither service availability nor correct execution.
func (h *Host) Probe(parent context.Context, remote Contact) (string, error) {
	if err := parent.Err(); err != nil {
		return "", err
	}
	if h.transport == nil || h.ctx.Err() != nil {
		return "", ErrDisabled
	}
	id, err := peerID(remote.PublicKey)
	if err != nil || h.gate.peers[id] == nil {
		h.gate.rejected.Add(1)
		return "", ErrDenied
	}
	addrs, err := parseReach(h.gate.reach, remote.Addrs, false)
	if err != nil {
		h.gate.rejected.Add(1)
		return "", ErrDenied
	}
	return h.prove(parent, id, addrs, false)
}

// ProbeThrough is Probe for an invited peer whose address is not known or
// not reachable: it asks each listed meeting point to carry the call. It
// answers "relay" when a point carried it. The point sees who called whom
// and how much, and nothing of what was said.
func (h *Host) ProbeThrough(parent context.Context, public ed25519.PublicKey) (string, error) {
	if err := parent.Err(); err != nil {
		return "", err
	}
	if h.transport == nil || h.ctx.Err() != nil {
		return "", ErrDisabled
	}
	id, err := peerID(public)
	ways := h.gate.ways()
	if err != nil || h.gate.peers[id] == nil || len(ways) == 0 {
		h.gate.rejected.Add(1)
		return "", ErrDenied
	}
	return h.prove(parent, id, ways, true)
}

func (h *Host) prove(parent context.Context, id peer.ID, addrs []ma.Multiaddr, through bool) (string, error) {
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return "", ErrBusy
	}
	timeout := probeTimeout
	if through {
		timeout = throughTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	stop := context.AfterFunc(h.ctx, cancel)
	defer stop()

	kind, err := h.exchange(ctx, id, addrs, through)
	if err != nil || ctx.Err() != nil {
		h.failed.Add(1)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", ErrProbe
	}
	h.sent.Add(1)
	return kind, nil
}

func (h *Host) exchange(ctx context.Context, id peer.ID, addrs []ma.Multiaddr, through bool) (string, error) {
	conn, err := h.reach(ctx, id, addrs, through)
	if err != nil || conn.RemotePeer() != id {
		return "", ErrProbe
	}
	open := ctx
	if through {
		open = network.WithAllowLimitedConn(ctx, "asked for a meeting point")
	}
	s, err := conn.NewStream(open)
	if err != nil {
		return "", ErrProbe
	}
	finished := false
	defer func() {
		if finished {
			_ = s.Close()
		} else {
			_ = s.Reset()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if s.SetDeadline(deadline) != nil || multistream.SelectProtoOrFail(h.probe, s) != nil ||
		s.SetProtocol(h.probe) != nil {
		return "", ErrProbe
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return "", ErrProbe
	}
	if n, err := s.Write(challenge[:]); err != nil || n != len(challenge) || s.CloseWrite() != nil {
		return "", ErrProbe
	}
	got, err := readBlock(s)
	want := h.response(challenge)
	if err != nil || !bytes.Equal(got[:], want[:]) {
		return "", ErrProbe
	}
	finished = true
	if carried, _ := h.gate.route(conn.RemoteMultiaddr()); carried {
		return "relay", nil
	}
	return conn.ConnState().Transport, nil
}
