//go:build darwin || linux

package p2p

import (
	"context"
	"sync"
	"time"

	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	carried "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/proto"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"
)

const (
	maxPoints = 8
	// A host holds a place at the first few listed points that answer. A
	// caller tries every listed point, so the two always share one that is up.
	maxPlaces      = 3
	holdTimeout    = 5 * time.Second
	throughTimeout = 10 * time.Second
)

// How often a host checks its places. Tests shorten it.
var holdEvery = 10 * time.Second

var carriedAddr = ma.StringCast("/p2p-circuit")

// What a meeting point lends. A carried connection is the fallback for two
// computers that cannot reach each other directly, so each one is bounded in
// time and bytes, and a peer or an address can hold only a few.
var meetLimits = relay.Resources{
	Limit:                  &relay.RelayLimit{Duration: 30 * time.Minute, Data: 32 << 20},
	ReservationTTL:         20 * time.Minute,
	MaxReservations:        128,
	MaxCircuits:            8, // per peer, calling or called: more than callsToPeer
	BufferSize:             4096,
	MaxReservationsPerPeer: 1,
	MaxReservationsPerIP:   4,
	MaxReservationsPerASN:  32,
}

// promising is the host the relay service sees. Asked for its own key, it
// hands over the one that signs a promised place.
type promising struct {
	host.Host
	store promised
}

func (p promising) Peerstore() peerstore.Peerstore { return p.store }

type promised struct {
	peerstore.Peerstore
	self peer.ID
	key  ic.PrivKey
}

func (p promised) PrivKey(id peer.ID) ic.PrivKey {
	if id == p.self {
		return p.key
	}
	return nil
}

type placesHeld struct {
	mu    sync.Mutex
	renew map[peer.ID]time.Time
	seen  map[peer.ID]string // where each point sees this host over UDP
	done  chan struct{}
}

// route reads the far address of a connection or dial. A carried one must
// name a listed point and the address that point is reached at, and nothing
// after it.
func (g *gate) route(addr ma.Multiaddr) (through, ok bool) {
	if addr == nil {
		return false, false
	}
	direct, rest := ma.SplitFunc(addr, func(c ma.Component) bool { return c.Protocol().Code == ma.P_CIRCUIT })
	if rest == nil {
		return false, g.reach.Valid(addr, false)
	}
	if len(rest) != 1 || direct == nil {
		return true, false
	}
	info, err := peer.AddrInfoFromP2pAddr(direct)
	return true, err == nil && len(info.Addrs) == 1 && g.points[info.ID] != nil && g.reach.Valid(info.Addrs[0], false)
}

// admits decides who may be at the far end. An invited peer may be reached
// either way. A point is only ever called, directly. A meeting point takes
// calls from anyone and makes none.
func (g *gate) admits(dir network.Direction, id peer.ID, through bool) bool {
	switch {
	case g.peers[id] != nil:
		return true
	case g.points[id] != nil:
		return !through && dir == network.DirOutbound
	}
	return g.meet && !through && dir == network.DirInbound
}

// ways lists the route to a peer through each listed point, in listed order.
func (g *gate) ways() []ma.Multiaddr {
	var out []ma.Multiaddr
	for _, id := range g.order {
		hop, err := ma.NewComponent("p2p", id.String())
		if err != nil {
			continue
		}
		for _, a := range g.points[id] {
			out = append(out, ma.Join(a, hop.Multiaddr(), carriedAddr))
		}
	}
	return out
}

// forgive drops the swarm's growing pause after failed dials for the points
// and the given peers. It would keep a host away from a point that is back.
func (h *Host) forgive(peers ...peer.ID) {
	sw, ok := h.transport.Network().(*swarm.Swarm)
	if !ok {
		return
	}
	for _, id := range append(peers, h.gate.order...) {
		sw.Backoff().Clear(id)
	}
}

func longLived(id string) bool {
	return id == circuit.ProtoIDv2Hop || id == circuit.ProtoIDv2Stop
}

// hold keeps a place at up to maxPlaces listed points until the host closes.
// A point that is down or full is tried again on the next round.
func (h *Host) hold() {
	defer close(h.held.done)
	for {
		h.holdOnce()
		select {
		case <-h.ctx.Done():
			return
		case <-time.After(holdEvery):
		}
	}
}

func (h *Host) holdOnce() {
	places := 0
	for _, id := range h.gate.order {
		if places >= maxPlaces || h.ctx.Err() != nil {
			return
		}
		h.held.mu.Lock()
		renew, have := h.held.renew[id]
		h.held.mu.Unlock()
		// A point forgets a place when the connection to it ends.
		if have && time.Now().Before(renew) && h.transport.Network().Connectedness(id) == network.Connected {
			places++
			h.note(id)
			continue
		}
		// This loop paces the retries.
		h.forgive()
		ctx, cancel := context.WithTimeout(network.WithDialPeerTimeout(h.ctx, holdTimeout), holdTimeout)
		place, err := carried.Reserve(ctx, h.transport, peer.AddrInfo{ID: id, Addrs: h.gate.points[id]})
		cancel()
		h.held.mu.Lock()
		if err != nil {
			delete(h.held.renew, id)
			delete(h.held.seen, id)
		} else {
			h.held.renew[id] = time.Now().Add(time.Until(place.Expiration) / 2)
			places++
		}
		h.held.mu.Unlock()
		if err == nil {
			h.note(id)
		}
	}
}

// note asks a point again each round. A router can give this host a new
// address at any time, and the question keeps the router's entry alive.
func (h *Host) note(id peer.ID) {
	seen := h.ask(id)
	h.held.mu.Lock()
	defer h.held.mu.Unlock()
	if seen == "" {
		delete(h.held.seen, id)
		return
	}
	h.held.seen[id] = seen
}

// Places counts the listed points this host can be called through now.
func (h *Host) Places() int {
	if h == nil || h.transport == nil || h.held.renew == nil {
		return 0
	}
	h.held.mu.Lock()
	defer h.held.mu.Unlock()
	n := 0
	for id := range h.held.renew {
		if h.transport.Network().Connectedness(id) == network.Connected {
			n++
		}
	}
	return n
}
