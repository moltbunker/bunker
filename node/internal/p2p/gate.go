//go:build darwin || linux

package p2p

import (
	"crypto/ed25519"

	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/records"
	"github.com/libp2p/go-libp2p/core/control"
	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	tls "github.com/libp2p/go-libp2p/p2p/security/tls"
	ma "github.com/multiformats/go-multiaddr"
)

func peerID(public ed25519.PublicKey) (peer.ID, error) {
	if !records.ValidIssuer(public) {
		return "", ErrDenied
	}
	key, err := ic.UnmarshalEd25519PublicKey(public)
	if err != nil {
		return "", ErrDenied
	}
	return peer.IDFromPublicKey(key)
}

// Invited checks the host's immutable invitation list without dialing.
func (h *Host) Invited(public ed25519.PublicKey) bool {
	if h == nil || h.gate == nil {
		return false
	}
	id, err := peerID(public)
	return err == nil && h.gate.peers[id] != nil
}

func newGate(local ed25519.PublicKey, invited []ed25519.PublicKey, reach loopback.Reach, points []Contact) (*gate, error) {
	self, err := peerID(local)
	if err != nil || len(invited) > 16 || len(points) > maxPoints {
		return nil, ErrConfig
	}
	g := &gate{reach: reach, peers: make(map[peer.ID]chan struct{}, len(invited)), points: make(map[peer.ID][]ma.Multiaddr, len(points))}
	for _, pin := range invited {
		id, err := peerID(pin)
		if err != nil || id == self || g.peers[id] != nil {
			return nil, ErrConfig
		}
		g.peers[id] = make(chan struct{}, 1)
	}
	// A point is not a peer. It gets no service and no invitation by being
	// listed, so one key cannot be both.
	for _, p := range points {
		id, err := peerID(p.PublicKey)
		addrs, addrErr := parseReach(reach, p.Addrs, false)
		if err != nil || addrErr != nil || id == self || g.peers[id] != nil || g.points[id] != nil {
			return nil, ErrConfig
		}
		g.points[id] = addrs
		g.order = append(g.order, id)
	}
	return g, nil
}

func listenerAddresses(cfg Config) ([]ma.Multiaddr, error) {
	if cfg.OutboundOnly {
		if len(cfg.Listen) != 0 || cfg.ProbeRelay {
			return nil, ErrConfig
		}
		return nil, nil
	}
	return parseReach(cfg.Reach, cfg.Listen, true)
}

// parseAddresses keeps to this computer. Every service that has not been
// widened parses its contacts here, whatever the host's reach.
func parseAddresses(input []string, listen bool) ([]ma.Multiaddr, error) {
	return parseReach(loopback.Local, input, listen)
}

func parseReach(reach loopback.Reach, input []string, listen bool) ([]ma.Multiaddr, error) {
	addrs, err := reach.Parse(input, listen)
	if err != nil {
		return nil, ErrConfig
	}
	return addrs, nil
}

func (g *gate) allow(ok bool) bool {
	if !ok {
		g.rejected.Add(1)
	}
	return ok
}

func (g *gate) InterceptPeerDial(id peer.ID) bool {
	return g.allow(g.peers[id] != nil || g.points[id] != nil)
}
func (g *gate) InterceptAddrDial(id peer.ID, addr ma.Multiaddr) bool {
	through, ok := g.route(addr)
	return g.allow(ok && g.admits(network.DirOutbound, id, through))
}
func (g *gate) InterceptAccept(c network.ConnMultiaddrs) bool {
	_, ok := g.route(c.RemoteMultiaddr())
	return g.allow(!g.outboundOnly && ok)
}
func (g *gate) InterceptSecured(dir network.Direction, id peer.ID, c network.ConnMultiaddrs) bool {
	through, ok := g.route(c.RemoteMultiaddr())
	return g.allow(ok && g.admits(dir, id, through))
}

// A carried connection is secured end to end by this host's one upgrader,
// which offers TLS and yamux and nothing else. The side that accepted it
// reports that stack. The side that dialed reports only the carrier's name.
func (g *gate) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	id := c.RemotePeer()
	s := c.ConnState()
	through, ok := g.route(c.RemoteMultiaddr())
	stack := s.Transport == "tcp" && s.Security == tls.ID && s.StreamMultiplexer == yamux.ID
	supported := stack || s.Transport == "quic-v1"
	if through {
		supported = stack || s.Transport == "p2p-circuit"
	}
	return g.allow(supported && ok && g.admits(c.Stat().Direction, id, through) && c.RemotePublicKey() != nil &&
		id.MatchesPublicKey(c.RemotePublicKey())), 0
}
