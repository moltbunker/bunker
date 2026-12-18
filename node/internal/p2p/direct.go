//go:build darwin || linux

package p2p

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"strings"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
)

// Two peers that met through a point use it to find a way to each other
// without it. Each says where a meeting point sees it and where it listens.
// From the two answers both pick the same way: the one that is openly
// reachable is dialed, two behind one router try the addresses behind it,
// and two behind different routers open their routers towards each other at
// the same moment. That last way is UDP only: this host dials TCP from a
// fresh port, which the other router has never seen.
const (
	directTimeout = 10 * time.Second
	directDial    = 3 * time.Second
	directPunch   = 6 * time.Second
	maxOffer      = 512

	wayCalled = 'b' // the caller dials the called peer
	wayCaller = 'a' // the called peer dials the caller
	wayPunch  = 'p' // both open their routers at once
)

type offer struct {
	seen   string   // where the points see this host over UDP, if they agree
	listen []string // where it listens
	open   bool     // seen at an address it listens on: no router in the way
}

func (h *Host) seenProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/seen/1.0.0")
}

func (h *Host) directProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/direct/1.0.0")
}

// A meeting point tells any caller the address its connection comes from.
func (h *Host) serveSeen(_ protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok {
		return ErrDenied
	}
	return put(s, []byte(s.Conn().RemoteMultiaddr().String()))
}

// ask learns where one point sees this host. Only an address on the UDP
// socket this host also listens on is of use to another peer.
func (h *Host) ask(id peer.ID) string {
	conns := h.transport.Network().ConnsToPeer(id)
	if len(conns) == 0 {
		return ""
	}
	ctx, cancel := context.WithTimeout(h.ctx, probeTimeout)
	defer cancel()
	s, stop, err := negotiateStream(ctx, conns[0], h.seenProtocol())
	if err != nil {
		return ""
	}
	defer stop()
	raw, err := io.ReadAll(io.LimitReader(s, 129))
	_ = s.Close()
	if err != nil || len(raw) > 128 {
		return ""
	}
	addrs, err := parseReach(h.gate.reach, []string{string(raw)}, false)
	if err != nil || addrs[0][1].Protocol().Code != ma.P_UDP {
		return ""
	}
	return addrs[0].String()
}

func (h *Host) offer() offer {
	o := offer{listen: h.contact.Addrs}
	h.held.mu.Lock()
	defer h.held.mu.Unlock()
	for id, seen := range h.held.seen {
		if h.transport.Network().Connectedness(id) != network.Connected {
			continue
		}
		// Two points that see different addresses mean a router that picks
		// a new port for every destination. No peer can aim at that.
		if o.seen != "" && o.seen != seen {
			return offer{listen: h.contact.Addrs}
		}
		o.seen = seen
	}
	for _, a := range o.listen {
		o.open = o.open || a == o.seen
	}
	return o
}

// Seen is the address the meeting points agree this host is at, or empty.
func (h *Host) Seen() string {
	if h == nil || h.transport == nil || h.held.seen == nil {
		return ""
	}
	return h.offer().seen
}

func (o offer) encode() []byte {
	flag := "-"
	if o.open {
		flag = "o"
	}
	body := strings.Join(append([]string{flag, o.seen}, o.listen...), "\n")
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(body))), body...)
}

// readOffer takes what an invited peer says about itself. Every address is
// checked like any other this host is asked to dial.
func (h *Host) readOffer(r io.Reader) (offer, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return offer{}, ErrProbe
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < 2 || n > maxOffer {
		return offer{}, ErrProbe
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return offer{}, ErrProbe
	}
	lines := strings.Split(string(body), "\n")
	if len(lines) < 2 || len(lines) > 4 || (lines[0] != "o" && lines[0] != "-") {
		return offer{}, ErrProbe
	}
	o := offer{open: lines[0] == "o", seen: lines[1], listen: lines[2:]}
	if o.seen != "" {
		addrs, err := parseReach(h.gate.reach, []string{o.seen}, false)
		if err != nil || addrs[0][1].Protocol().Code != ma.P_UDP {
			return offer{}, ErrProbe
		}
	}
	if len(o.listen) > 0 {
		if _, err := parseReach(h.gate.reach, o.listen, false); err != nil {
			return offer{}, ErrProbe
		}
	}
	return o, nil
}

func ipOf(addr string) string {
	parts := strings.Split(addr, "/")
	if len(parts) < 3 {
		return ""
	}
	return parts[2]
}

// way is what both peers work out from the same two offers.
func way(caller, called offer) byte {
	switch {
	case called.open && len(called.listen) > 0:
		return wayCalled
	case caller.open && len(caller.listen) > 0:
		return wayCaller
	case caller.seen == "" || called.seen == "":
		return 0
	case ipOf(caller.seen) == ipOf(called.seen) && len(called.listen) > 0:
		return wayCalled
	}
	return wayPunch
}

func (h *Host) choose(caller, called offer) byte {
	if h.forced != 0 {
		return h.forced
	}
	return way(caller, called)
}

func (h *Host) direct(id peer.ID) network.Conn {
	for _, c := range h.transport.Network().ConnsToPeer(id) {
		if through, ok := h.gate.route(c.RemoteMultiaddr()); ok && !through {
			return c
		}
	}
	return nil
}

// dialDirect dials only the given addresses and never settles for a carried
// connection. punching says which side of a hole punch this host is.
func (h *Host) dialDirect(ctx context.Context, id peer.ID, addrs []string, punching, client bool) error {
	parsed, err := parseReach(h.gate.reach, addrs, false)
	if err != nil {
		return ErrDenied
	}
	token := h.gate.peers[id]
	select {
	case token <- struct{}{}:
		defer func() { <-token }()
	case <-ctx.Done():
		return ctx.Err()
	}
	h.forgive(id)
	limit := directDial
	ctx = network.WithForceDirectDial(ctx, "direct")
	if punching {
		limit = directPunch
		ctx = network.WithSimultaneousConnect(ctx, client, "direct")
	}
	ctx, cancel := context.WithTimeout(network.WithDialPeerTimeout(ctx, limit), limit)
	defer cancel()
	store := h.transport.Peerstore()
	store.ClearAddrs(id)
	store.AddAddrs(id, parsed, limit)
	defer store.ClearAddrs(id)
	if _, err := h.transport.Network().DialPeer(ctx, id); err != nil {
		return ErrProbe
	}
	return nil
}

// The called peer's side. It runs on a carried connection from an invited
// peer, like every stream that is not for a meeting point.
func (h *Host) serveDirect(_ protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || s.SetDeadline(time.Now().Add(directTimeout)) != nil {
		return ErrDenied
	}
	id := s.Conn().RemotePeer()
	theirs, err := h.readOffer(s)
	mine := h.offer()
	if err != nil || put(s, mine.encode()) != nil {
		return ErrProbe
	}
	ctx, cancel := context.WithTimeout(h.ctx, directTimeout)
	defer cancel()
	switch h.choose(theirs, mine) {
	case wayCaller:
		err = h.dialDirect(ctx, id, theirs.listen, false, false)
	case wayPunch:
		var start [1]byte
		if _, err := io.ReadFull(s, start[:]); err != nil || start[0] != wayPunch {
			return ErrProbe
		}
		err = h.dialDirect(ctx, id, []string{theirs.seen}, true, false)
	default:
		// The caller dials, or there is no way. Wait for it to hang up.
		_, _ = io.Copy(io.Discard, io.LimitReader(s, 1))
		return nil
	}
	done := []byte{0}
	if err == nil {
		done[0] = 1
	}
	return put(s, done)
}

// Direct turns a connection that a meeting point carries into one the two
// peers hold themselves, and closes the carried one. It returns the new
// connection's transport. ErrProbe means the two found no way without the
// point, and they stay on it.
func (h *Host) Direct(parent context.Context, public ed25519.PublicKey) (string, error) {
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
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return "", ErrBusy
	}
	ctx, cancel := context.WithTimeout(parent, directTimeout+throughTimeout)
	defer cancel()
	stop := context.AfterFunc(h.ctx, cancel)
	defer stop()
	conn, err := h.reach(ctx, id, ways, true)
	if err != nil {
		h.failed.Add(1)
		return "", ErrProbe
	}
	if through, _ := h.gate.route(conn.RemoteMultiaddr()); through {
		if err := h.negotiateDirect(ctx, id, conn); err != nil {
			h.failed.Add(1)
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", ErrProbe
		}
	}
	// When the other side dialed, it knows of the connection a moment
	// before this side has finished accepting it.
	found := h.direct(id)
	for wait := time.Now().Add(2 * time.Second); found == nil && time.Now().Before(wait) && ctx.Err() == nil; found = h.direct(id) {
		time.Sleep(10 * time.Millisecond)
	}
	if found == nil {
		h.failed.Add(1)
		return "", ErrProbe
	}
	// The point's part is over. Free the place it lent.
	for _, c := range h.transport.Network().ConnsToPeer(id) {
		if through, _ := h.gate.route(c.RemoteMultiaddr()); through {
			_ = c.Close()
		}
	}
	h.sent.Add(1)
	return found.ConnState().Transport, nil
}

func (h *Host) negotiateDirect(ctx context.Context, id peer.ID, carried network.Conn) error {
	s, stop, err := negotiateStream(network.WithAllowLimitedConn(ctx, "direct"), carried, h.directProtocol())
	if err != nil {
		return err
	}
	defer stop()
	defer func() { _ = s.Reset() }()
	if s.SetDeadline(time.Now().Add(directTimeout)) != nil {
		return ErrProbe
	}
	mine := h.offer()
	asked := time.Now()
	if put(s, mine.encode()) != nil {
		return ErrProbe
	}
	theirs, err := h.readOffer(s)
	if err != nil {
		return err
	}
	trip := time.Since(asked)
	switch h.choose(mine, theirs) {
	case wayCalled:
		return h.dialDirect(ctx, id, theirs.listen, false, false)
	case wayCaller:
		var done [1]byte
		if _, err := io.ReadFull(s, done[:]); err != nil || done[0] != 1 {
			return ErrProbe
		}
		return nil
	case wayPunch:
		// The start signal takes half a round trip to arrive. Wait as long,
		// so both sides send their first packet at about the same moment.
		if put(s, []byte{wayPunch}) != nil {
			return ErrProbe
		}
		select {
		case <-time.After(trip / 2):
		case <-ctx.Done():
			return ctx.Err()
		}
		return h.dialDirect(ctx, id, []string{theirs.seen}, true, true)
	}
	return ErrProbe
}
