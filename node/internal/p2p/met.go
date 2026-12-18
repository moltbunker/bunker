//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"slices"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// A host remembers where it last reached each invited peer without a
// meeting point, and goes back there when the connection is lost. That
// works with every meeting point off. The address is a hint: whoever is at
// it still has to be the invited peer and prove its key.
//
// Two peers behind routers find each other again only if both try at about
// the same time, because a router lets in only what its own side has just
// written to. So both try on the same ticks of the clock: every tick for
// the first two minutes after the connection is lost, then every five
// minutes. Both dial. When both get through, one of the two connections is
// closed.
const (
	rejoinSoon  = 2 * time.Minute
	rejoinLater = 5 * time.Minute
)

// Tests shorten the tick.
var rejoinEvery = 10 * time.Second

type metPeers struct {
	mu      sync.Mutex
	at      map[peer.ID]Contact
	lost    map[peer.ID]time.Time
	changed chan struct{}
	dials   sync.WaitGroup
	done    chan struct{}
}

// recall loads what an earlier run remembered. A hint that no longer fits,
// such as a peer that is not invited any more, is dropped.
func (h *Host) recall(remembered []Contact) {
	h.met.at = make(map[peer.ID]Contact, len(remembered))
	h.met.lost = make(map[peer.ID]time.Time)
	h.met.changed = make(chan struct{}, 1)
	h.met.done = make(chan struct{})
	for _, c := range remembered {
		id, err := peerID(c.PublicKey)
		if err != nil || h.gate.peers[id] == nil || len(c.Addrs) != 1 {
			continue
		}
		if addrs, err := parseReach(h.gate.reach, c.Addrs, false); err == nil {
			h.met.at[id] = Contact{PublicKey: bytes.Clone(c.PublicKey), Addrs: []string{addrs[0].String()}}
		}
	}
}

// noted records a direct connection to an invited peer. A connection that
// came in over TCP left from a port the peer will not use again.
func (h *Host) noted(_ network.Network, c network.Conn) {
	id := c.RemotePeer()
	addr := c.RemoteMultiaddr()
	through, ok := h.gate.route(addr)
	if !ok || through || h.gate.peers[id] == nil {
		return
	}
	go h.keepOne(id, c)
	if c.Stat().Direction == network.DirInbound && addr[1].Protocol().Code != ma.P_UDP {
		return
	}
	public, err := id.ExtractPublicKey()
	if err != nil {
		return
	}
	key, err := public.Raw()
	if err != nil {
		return
	}
	h.met.mu.Lock()
	delete(h.met.lost, id)
	h.met.at[id] = Contact{PublicKey: ed25519.PublicKey(key), Addrs: []string{addr.String()}}
	h.met.mu.Unlock()
	select {
	case h.met.changed <- struct{}{}:
	default:
	}
}

// keepOne settles two peers that dialed each other at the same moment and
// both got through. Both keep the connection that the peer with the smaller
// ID dialed, so both close the same one.
func (h *Host) keepOne(id peer.ID, fresh network.Conn) {
	mine := func(c network.Conn) bool { return c.Stat().Direction == network.DirOutbound }
	for _, other := range h.transport.Network().ConnsToPeer(id) {
		through, ok := h.gate.route(other.RemoteMultiaddr())
		if other == fresh || !ok || through || mine(other) == mine(fresh) {
			continue
		}
		if mine(other) == (h.transport.ID() < id) {
			_ = fresh.Close()
			return
		}
		_ = other.Close()
	}
}

// due says whether a peer lost at one tick is tried again at another.
func due(lost, tick time.Time) bool {
	return tick.Sub(lost) < rejoinSoon || tick.Truncate(rejoinLater).Equal(tick)
}

// rejoin goes back to remembered peers this host has no direct connection
// to, on the clock's ticks, until the host closes.
func (h *Host) rejoin() {
	defer close(h.met.done)
	defer h.met.dials.Wait()
	for {
		tick := time.Now().Truncate(rejoinEvery).Add(rejoinEvery)
		wake := time.NewTimer(time.Until(tick))
		select {
		case <-h.ctx.Done():
			wake.Stop()
			return
		case <-h.met.changed:
			wake.Stop()
			h.remember(h.Met())
			continue
		case <-wake.C:
		}
		h.met.mu.Lock()
		for id, c := range h.met.at {
			if h.direct(id) != nil {
				delete(h.met.lost, id)
				continue
			}
			lost, ok := h.met.lost[id]
			if !ok {
				lost = tick
				h.met.lost[id] = tick
			}
			if !due(lost, tick) {
				continue
			}
			// One try ends before the next tick. Each packet of it also
			// keeps this side's router open for the peer's own try.
			h.met.dials.Add(1)
			go func() {
				defer h.met.dials.Done()
				ctx, cancel := context.WithTimeout(h.ctx, rejoinEvery*4/5)
				defer cancel()
				_ = h.dialDirect(ctx, id, c.Addrs, false, false)
			}()
		}
		h.met.mu.Unlock()
	}
}

// Met lists the invited peers this host has reached directly, each with
// the one address it was last reached at, ordered by key.
func (h *Host) Met() []Contact {
	if h == nil || h.met.at == nil {
		return nil
	}
	h.met.mu.Lock()
	defer h.met.mu.Unlock()
	out := make([]Contact, 0, len(h.met.at))
	for _, c := range h.met.at {
		out = append(out, Contact{PublicKey: bytes.Clone(c.PublicKey), Addrs: slices.Clone(c.Addrs)})
	}
	slices.SortFunc(out, func(a, b Contact) int { return bytes.Compare(a.PublicKey, b.PublicKey) })
	return out
}
