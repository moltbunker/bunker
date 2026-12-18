//go:build darwin || linux

package peer

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/connmgr"
	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	libpeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/sec"
	blankhost "github.com/libp2p/go-libp2p/p2p/host/blank"
	"github.com/libp2p/go-libp2p/p2p/host/eventbus"
	"github.com/libp2p/go-libp2p/p2p/host/peerstore/pstoremem"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	upgrader "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	relayed "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	tls "github.com/libp2p/go-libp2p/p2p/security/tls"
	quic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/quicreuse"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ma "github.com/multiformats/go-multiaddr"
)

var ErrBound = errors.New("peer transport already bound")
var ErrTransport = errors.New("peer transport unavailable")

type boundHost struct {
	host.Host
	close func() error
}

func (h *boundHost) Close() error { return h.close() }

// BindTransport builds only the two transports that need the private key.
// The caller owns the connection gate, resources, listeners and protocols.
// No address discovery, Identify, ping, NAT or DNS services are started.
// With throughRelays the host can also dial and accept connections that a
// relay carries. Those run the same handshake end to end and pass the same
// gate. The host reserves at no relay and serves none by itself.
func (id *Identity) BindTransport(gate connmgr.ConnectionGater, limits network.ResourceManager, udp *quicreuse.ConnManager, throughRelays bool) (host.Host, error) {
	if id == nil || id.state == nil || gate == nil || limits == nil || udp == nil {
		return nil, ErrTransport
	}
	state := id.state
	state.mu.Lock()
	if state.bound {
		state.mu.Unlock()
		return nil, ErrBound
	}
	if state.private == nil {
		state.mu.Unlock()
		return nil, ErrTransport
	}
	state.bound = true
	state.mu.Unlock()
	release := func() { state.mu.Lock(); state.bound = false; state.mu.Unlock() }
	var cleanup []func() error
	closeAll := sync.OnceValue(func() error {
		var err error
		for i := len(cleanup) - 1; i >= 0; i-- {
			err = errors.Join(err, cleanup[i]())
		}
		release()
		return err
	})
	success := false
	defer func() {
		if !success {
			_ = closeAll()
		}
	}()

	pub, err := ic.UnmarshalEd25519PublicKey(id.Public())
	if err != nil {
		return nil, ErrTransport
	}
	key := &bootstrapSigner{active: state, public: pub}
	defer key.disable()
	local, err := libpeer.IDFromPrivateKey(key)
	if err != nil {
		return nil, ErrTransport
	}
	store, err := pstoremem.NewPeerstore()
	if err != nil {
		return nil, err
	}
	cleanup = append(cleanup, store.Close)
	bus := eventbus.NewBus()
	sw, err := swarm.NewSwarm(local, store, bus,
		swarm.WithConnectionGater(gate), swarm.WithResourceManager(limits),
		swarm.WithMultiaddrResolver(noDNS{}), swarm.WithDialRanker(preferQUIC),
		swarm.WithDialTimeout(1500*time.Millisecond), swarm.WithDialTimeoutLocal(1500*time.Millisecond))
	if err != nil {
		return nil, err
	}
	cleanup = append(cleanup, sw.Close)
	mux := []upgrader.StreamMuxer{{ID: yamux.ID, Muxer: yamux.DefaultTransport}}
	secure, err := tls.New(tls.ID, key, mux)
	if err != nil {
		return nil, ErrTransport
	}
	upgrade, err := upgrader.New([]sec.SecureTransport{secure}, mux, nil, limits, gate, upgrader.WithAcceptTimeout(2*time.Second))
	if err != nil {
		return nil, err
	}
	tcpTransport, err := tcp.NewTCPTransport(upgrade, limits, nil, tcp.DisableReuseport(), tcp.WithConnectionTimeout(1500*time.Millisecond))
	if err != nil {
		return nil, err
	}
	if err = sw.AddTransport(tcpTransport); err != nil {
		return nil, err
	}
	quicTransport, err := quic.NewTransport(key, udp, nil, gate, limits)
	if err != nil {
		return nil, ErrTransport
	}
	if err = sw.AddTransport(quicTransport); err != nil {
		return nil, err
	}

	// BlankHost seals its local peer record during construction. Forget the
	// private key immediately after, before exposing a host or any listeners.
	if err = store.AddPrivKey(local, key); err != nil {
		return nil, ErrTransport
	}
	bare := blankhost.NewBlankHost(sw, blankhost.WithEventBus(bus))
	store.RemovePeer(local)
	if bare == nil || store.PrivKey(local) != nil {
		return nil, ErrTransport
	}
	if throughRelays {
		carried, err := relayed.New(bare, upgrade)
		if err != nil {
			return nil, ErrTransport
		}
		if err = sw.AddTransport(carried); err != nil {
			return nil, err
		}
		carried.Start()
	}
	success = true
	return &boundHost{Host: bare, close: closeAll}, nil
}

type noDNS struct{}

func (noDNS) ResolveDNSAddr(context.Context, libpeer.ID, ma.Multiaddr, int, int) ([]ma.Multiaddr, error) {
	return nil, ErrTransport
}
func (noDNS) ResolveDNSComponent(context.Context, ma.Multiaddr, int) ([]ma.Multiaddr, error) {
	return nil, ErrTransport
}

// The stock 30 ms private-network lead let TCP win before the QUIC handshake
// on a loaded single-core guest. Use libp2p's 250 ms public-network lead for
// mixed routes. A lone TCP address or a failed QUIC dial can start immediately.
func preferQUIC(addrs []ma.Multiaddr) []network.AddrDelay {
	ranked := swarm.DefaultDialRanker(addrs)
	for i := range ranked {
		if ranked[i].Delay == swarm.PrivateTCPDelay && len(ranked[i].Addr) == 2 && ranked[i].Addr[1].Protocol().Code == ma.P_TCP {
			ranked[i].Delay = swarm.PublicTCPDelay
		}
	}
	return ranked
}
