//go:build darwin || linux

package p2p

import (
	"context"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// A service that was widened beyond one computer reaches an invited peer
// the best way there is: over the direct connection it has, else over a
// carried one it has, else by dialing the peer's named address, else through
// the listed meeting points. After it used a carried connection the two
// peers look for a direct one in the background, so the next call does not
// lean on a point again.
const upgradeEvery = time.Minute

type upgrading struct {
	mu     sync.Mutex
	last   map[peer.ID]time.Time
	closed bool
	wait   sync.WaitGroup
}

func (u *upgrading) close() {
	u.mu.Lock()
	u.closed = true
	u.mu.Unlock()
	u.wait.Wait()
}

// over names how a connection reaches the peer. The two ends of a carried
// connection see different transports under it, so both call it "relay".
func (h *Host) over(c network.Conn) string {
	if through, _ := h.gate.route(c.RemoteMultiaddr()); through {
		return "relay"
	}
	return c.ConnState().Transport
}

func (h *Host) carried(id peer.ID) network.Conn {
	for _, c := range h.transport.Network().ConnsToPeer(id) {
		if through, ok := h.gate.route(c.RemoteMultiaddr()); ok && through && !c.IsClosed() {
			return c
		}
	}
	return nil
}

// openWide opens a stream for a widened service. The caller's exchange
// binds both keys and the peer's signed listener, whatever carries it.
func (h *Host) openWide(ctx context.Context, remote Contact, pid protocol.ID) (network.Stream, func() bool, error) {
	id, err := peerID(remote.PublicKey)
	addrs, addrErr := parseReach(h.gate.reach, remote.Addrs, false)
	if err != nil || addrErr != nil || h.gate.peers[id] == nil {
		return nil, nil, ErrDenied
	}
	// With a carried connection and no direct one, the peer could not be
	// dialed a moment ago. Do not spend every call finding that out again.
	var conn network.Conn
	if h.direct(id) == nil {
		conn = h.carried(id)
	}
	if conn == nil {
		conn, err = h.connect(ctx, id, addrs)
		if ways := h.gate.ways(); err != nil && len(ways) > 0 && ctx.Err() == nil {
			conn, err = h.reach(ctx, id, ways, true)
		}
		if err != nil || conn.RemotePeer() != id {
			return nil, nil, ErrProbe
		}
	}
	if through, _ := h.gate.route(conn.RemoteMultiaddr()); !through {
		return negotiateStream(ctx, conn, pid)
	}
	s, stop, err := negotiateStream(network.WithAllowLimitedConn(ctx, "a widened service"), conn, pid)
	if err == nil {
		h.upgrade(id, conn)
	}
	return s, stop, err
}

// upgrade looks for a direct connection to a peer this host reached through
// a point, at most once a minute for each peer. The carried connection is
// closed once a direct one is there and nothing is in flight on it.
func (h *Host) upgrade(id peer.ID, carried network.Conn) {
	h.upgrades.mu.Lock()
	if h.upgrades.last == nil {
		h.upgrades.last = make(map[peer.ID]time.Time)
	}
	if last, ok := h.upgrades.last[id]; (ok && time.Since(last) < upgradeEvery) || h.upgrades.closed {
		h.upgrades.mu.Unlock()
		return
	}
	h.upgrades.last[id] = time.Now()
	h.upgrades.wait.Add(1)
	h.upgrades.mu.Unlock()
	go func() {
		defer h.upgrades.wait.Done()
		ctx, cancel := context.WithTimeout(h.ctx, directTimeout+directPunch)
		defer cancel()
		// A host that holds a place first hears where its points see it.
		for h.held.seen != nil && h.Seen() == "" && ctx.Err() == nil && time.Until(deadlineOf(ctx)) > directTimeout {
			time.Sleep(50 * time.Millisecond)
		}
		if h.negotiateDirect(ctx, id, carried) != nil || h.direct(id) == nil {
			return
		}
		for len(carried.GetStreams()) > 0 && ctx.Err() == nil {
			time.Sleep(50 * time.Millisecond)
		}
		_ = carried.Close()
	}()
}

func deadlineOf(ctx context.Context) time.Time {
	t, _ := ctx.Deadline()
	return t
}
