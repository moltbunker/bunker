//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"slices"
	"sync"
	"time"

	provider "bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/records"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	rcmgr "github.com/libp2p/go-libp2p/p2p/host/resource-manager"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/libp2p/go-libp2p/p2p/transport/quicreuse"
	ma "github.com/multiformats/go-multiaddr"
	quic "github.com/quic-go/quic-go"
)

func resources(meet bool) rcmgr.Limiter {
	caps := rcmgr.PartialLimitConfig{
		System: rcmgr.ResourceLimits{
			Conns: 32, ConnsInbound: 16, ConnsOutbound: 16, FD: 64,
			Streams: 64, StreamsInbound: 32, StreamsOutbound: 32, Memory: 64 << 20,
		},
		Transient:   rcmgr.ResourceLimits{Conns: 12, Streams: 32, Memory: 32 << 20},
		PeerDefault: rcmgr.ResourceLimits{Conns: 4, Streams: 12, StreamsInbound: 8, StreamsOutbound: 8, Memory: 16 << 20},
		Stream:      rcmgr.ResourceLimits{Memory: 1 << 20},
	}
	if meet {
		// A meeting point serves many callers a little each. One peer gets
		// two connections and a few streams, and the resource manager's own
		// rule allows eight connections from one address.
		caps = rcmgr.PartialLimitConfig{
			System: rcmgr.ResourceLimits{
				Conns: 512, ConnsInbound: 512, ConnsOutbound: 1, FD: 600,
				Streams: 2048, StreamsInbound: 1024, StreamsOutbound: 1024, Memory: 256 << 20,
			},
			Transient:   rcmgr.ResourceLimits{Conns: 64, Streams: 128, Memory: 32 << 20},
			PeerDefault: rcmgr.ResourceLimits{Conns: 2, Streams: 16, StreamsInbound: 8, StreamsOutbound: 8, Memory: 8 << 20},
			Stream:      rcmgr.ResourceLimits{Memory: 1 << 20},
		}
	}
	return rcmgr.NewFixedLimiter(caps.Build(rcmgr.DefaultLimits.Scale(128<<20, 128)))
}

// plain reports a host that only proves who it is.
// sameService reports whether one object serves both roles.
func sameService(a, b any) bool {
	if a == nil || b == nil {
		return false
	}
	t := reflect.TypeOf(a)
	return t == reflect.TypeOf(b) && t.Kind() == reflect.Pointer && a == b
}

func (cfg Config) plain() bool {
	return !cfg.ProbeRelay && !cfg.MailboxOnly && cfg.Advertiser == nil && cfg.Leases == nil && cfg.Artifacts == nil &&
		cfg.Readiness == nil && cfg.Retention == nil && cfg.Backup == nil && cfg.Mailbox == nil && cfg.Paper == nil &&
		cfg.Wasm == nil && cfg.Directory == nil && cfg.Watch == nil
}

// Constrain the QUIC source without consulting the operating system's route
// table. The managed pool owns and closes listeners and dial sockets together.
type loopbackRoute struct{}

func (loopbackRoute) PreferredSourceIPForDestination(dst *net.UDPAddr) (net.IP, error) {
	ip := net.IPv4(127, 0, 0, 1)
	if dst == nil || !dst.IP.Equal(ip) {
		return nil, ErrDenied
	}
	return ip, nil
}

func udpSockets(reach loopback.Reach) (*quicreuse.ConnManager, error) {
	var reset quic.StatelessResetKey
	var token quic.TokenGeneratorKey
	if _, err := rand.Read(reset[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(token[:]); err != nil {
		return nil, err
	}
	if reach == loopback.Network {
		// A listener binds the one address it publishes. Only a dial-only
		// socket is left to the system's route to the destination.
		return quicreuse.NewConnManager(reset, token,
			quicreuse.OverrideListenUDP(func(_ string, a *net.UDPAddr) (net.PacketConn, error) {
				if a == nil || a.IP.To4() == nil || (a.IP.IsUnspecified() && a.Port != 0) ||
					(!a.IP.IsUnspecified() && !reach.Valid(udpAddress(a), true)) {
					return nil, ErrDenied
				}
				return net.ListenUDP("udp4", &net.UDPAddr{IP: a.IP.To4(), Port: a.Port})
			}))
	}
	// Even an ephemeral dial-only socket must bind the loopback interface.
	return quicreuse.NewConnManager(reset, token,
		quicreuse.OverrideSourceIPSelector(func() (quicreuse.SourceIPSelector, error) { return loopbackRoute{}, nil }),
		quicreuse.OverrideListenUDP(func(_ string, a *net.UDPAddr) (net.PacketConn, error) {
			if a == nil || (!a.IP.IsUnspecified() && !a.IP.Equal(net.IPv4(127, 0, 0, 1))) {
				return nil, ErrDenied
			}
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: a.Port})
		}))
}

func udpAddress(a *net.UDPAddr) ma.Multiaddr {
	addr, err := ma.NewMultiaddr(fmt.Sprintf("/ip4/%s/udp/%d/quic-v1", a.IP.To4(), a.Port))
	if err != nil {
		return nil
	}
	return addr
}

// Start ties the host to the daemon lifetime. Disabled configuration creates
// no transport resources. Every requested listener must bind successfully.
func Start(ctx context.Context, identity *provider.Identity, cfg Config) (*Host, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.Watch != nil && (!cfg.Enabled || cfg.OutboundOnly || cfg.MailboxOnly || cfg.ProbeRelay) {
		return nil, ErrConfig
	}
	// A WASM replica may also seed the exact approved component. Its
	// deployment never enables a paper, relay or generic provider role.
	if cfg.Wasm != nil && (!cfg.Enabled || cfg.Network != "wasm" || cfg.OutboundOnly || len(cfg.Listen) != 1 ||
		cfg.ProbeRelay || cfg.MailboxOnly || cfg.Advertiser != nil || cfg.Leases != nil || cfg.Paper != nil ||
		cfg.Readiness != nil || cfg.Retention != nil || cfg.Mailbox != nil || cfg.Backup != nil ||
		cfg.Directory != nil || cfg.Watch != nil || identity == nil || !cfg.Wasm.MatchesWasm(cfg.Network, identity)) {
		return nil, ErrConfig
	}
	// A node that hosts clones for other computers is reached at a listener,
	// and its requests name records of the WASM network only.
	if cfg.Place != nil && (!cfg.Enabled || cfg.Network != "wasm" || cfg.OutboundOnly || len(cfg.Listen) == 0 || cfg.Meet || cfg.Wasm != nil) {
		return nil, ErrConfig
	}
	// Beyond this computer, at a meeting point and through one, a host only
	// proves who it is. Each service is widened on its own, with its own
	// records and checks.
	if cfg.Reach != loopback.Local && cfg.Reach != loopback.Network {
		return nil, ErrConfig
	}
	// The public WASM service is widened: its requests are public, and each
	// one is bound to both keys and the signed listener. A clone also hands
	// its own program to the members its release names, who check every
	// piece against the signed hashes.
	wide := cfg
	if !cfg.Meet {
		if sameService(cfg.Wasm, cfg.Artifacts) {
			wide.Artifacts = nil
		}
		wide.Wasm = nil
	}
	if (cfg.Reach != loopback.Local || cfg.Meet || len(cfg.Points) > 0) && (!cfg.Enabled || !wide.plain()) {
		return nil, ErrConfig
	}
	// A meeting point invites nobody, so it has nobody to go back to.
	if (cfg.Remember == nil && len(cfg.Met) > 0) || (cfg.Remember != nil && (!cfg.Enabled || cfg.Meet)) {
		return nil, ErrConfig
	}
	// A meeting point is reached directly and holds no place elsewhere.
	if cfg.Meet && (cfg.OutboundOnly || len(cfg.Listen) == 0 || len(cfg.Points) > 0) {
		return nil, ErrConfig
	}
	if !cfg.Enabled {
		if len(cfg.Listen) > 0 || len(cfg.Invited) > 0 || cfg.ProbeRelay || cfg.OutboundOnly ||
			cfg.Advertiser != nil || cfg.Leases != nil || cfg.Artifacts != nil || cfg.Readiness != nil ||
			cfg.Retention != nil || cfg.Backup != nil || cfg.Mailbox != nil || cfg.MailboxOnly || cfg.Paper != nil || cfg.Directory != nil {
			return nil, ErrConfig
		}
		return &Host{}, nil
	}
	// quic-go implicitly writes connection traces if this variable is set.
	if !records.ValidNetwork(cfg.Network) || os.Getenv("QLOGDIR") != "" {
		return nil, ErrConfig
	}
	if cfg.Advertiser != nil && !cfg.Advertiser.Matches(cfg.Network, identity) {
		return nil, ErrConfig
	}
	if cfg.Leases != nil && (!cfg.Advertiser.Mode().CanProvide() || !cfg.Leases.Matches(cfg.Network, identity, cfg.Advertiser)) {
		return nil, ErrConfig
	}
	if cfg.Artifacts != nil && (identity == nil || !cfg.Artifacts.MatchesSource(cfg.Network, identity)) {
		return nil, ErrConfig
	}
	if cfg.Readiness != nil && (cfg.OutboundOnly || identity == nil || !cfg.Advertiser.Mode().CanProvide() ||
		!cfg.Readiness.MatchesReadiness(cfg.Network, identity)) {
		return nil, ErrConfig
	}
	if cfg.Retention != nil && (cfg.OutboundOnly || identity == nil || !cfg.Advertiser.Mode().CanProvide() ||
		!cfg.Retention.MatchesRetention(cfg.Network, identity)) {
		return nil, ErrConfig
	}
	if cfg.Backup != nil && (cfg.OutboundOnly || identity == nil || !cfg.Advertiser.Mode().CanProvide() ||
		!cfg.Backup.MatchesBackup(cfg.Network, identity)) {
		return nil, ErrConfig
	}
	if cfg.MailboxOnly && (cfg.Mailbox == nil || cfg.Advertiser != nil || cfg.Leases != nil ||
		cfg.Artifacts != nil || cfg.Readiness != nil || cfg.Retention != nil || cfg.Backup != nil ||
		cfg.Paper != nil || cfg.Directory != nil || cfg.ProbeRelay) {
		return nil, ErrConfig
	}
	if cfg.Mailbox != nil && (cfg.OutboundOnly || identity == nil || (!cfg.MailboxOnly && !cfg.Advertiser.Mode().CanProvide()) ||
		!cfg.Mailbox.MatchesMailbox(cfg.Network, identity)) {
		return nil, ErrConfig
	}
	if cfg.Paper != nil && (cfg.OutboundOnly || identity == nil || !cfg.Advertiser.Mode().CanProvide() ||
		!cfg.Paper.MatchesPaper(cfg.Network, identity)) {
		return nil, ErrConfig
	}
	// Serving listings is a separate opt-in. The paper checks above require
	// a serving role, listener and a service bound to this network and peer.
	if cfg.Directory != nil && (cfg.Paper == nil || !cfg.Directory.MatchesDirectory(cfg.Network, identity)) {
		return nil, ErrConfig
	}
	addrs, err := listenerAddresses(cfg)
	if err != nil {
		return nil, err
	}
	public := identity.Public()
	g, err := newGate(public, cfg.Invited, cfg.Reach, cfg.Points)
	if err != nil {
		return nil, err
	}
	g.outboundOnly = cfg.OutboundOnly
	g.meet = cfg.Meet
	limits, err := rcmgr.NewResourceManager(resources(cfg.Meet), rcmgr.WithMetricsDisabled())
	if err != nil {
		return nil, fmt.Errorf("create peer limits: %w", err)
	}
	udp, err := udpSockets(cfg.Reach)
	if err != nil {
		_ = limits.Close()
		return nil, fmt.Errorf("prepare QUIC: %w", err)
	}
	transport, err := identity.BindTransport(g, limits, udp, len(cfg.Points) > 0)
	if err != nil {
		_ = udp.Close()
		_ = limits.Close()
		return nil, fmt.Errorf("bind peer identity: %w", err)
	}
	life, cancel := context.WithCancel(ctx)
	h := &Host{transport: transport, ctx: life, gate: g, identity: identity, network: cfg.Network, advertiser: cfg.Advertiser, leases: cfg.Leases,
		artifacts: cfg.Artifacts, readiness: cfg.Readiness, retention: cfg.Retention, backup: cfg.Backup,
		mailbox: cfg.Mailbox, paper: cfg.Paper, wasm: cfg.Wasm, place: cfg.Place, directory: cfg.Directory, watch: cfg.Watch,
		contact: Contact{PublicKey: public}, probe: protocol.ID("/bunker/" + cfg.Network + "/probe/1.0.0"), calls: make(chan struct{}, 16)}
	h.close = sync.OnceValue(func() error {
		cancel()
		h.relay.shutdown()
		var err error
		if h.meeting != nil {
			err = h.meeting.Close()
		}
		if h.held.done != nil {
			<-h.held.done
		}
		if h.met.done != nil {
			<-h.met.done
		}
		h.upgrades.close()
		return errors.Join(err, transport.Close(), udp.Close(), limits.Close())
	})
	transport.Mux().AddHandler(h.probe, h.answer)
	if h.advertiser.Mode().CanProvide() {
		transport.Mux().AddHandler(h.offerProtocol(), h.serveOffer)
	}
	if cfg.Leases != nil {
		transport.Mux().AddHandler(h.leaseProtocol(), h.serveLease)
	}
	if cfg.Artifacts != nil {
		transport.Mux().AddHandler(h.artifactProtocol(), h.serveArtifact)
	}
	if cfg.ProbeRelay {
		h.enableProbeRelay()
	}
	transport.Network().SetStreamHandler(h.receive)
	for _, a := range addrs {
		if err := transport.Network().Listen(a); err != nil {
			_ = h.close()
			return nil, fmt.Errorf("listen on invited transport: %w", err)
		}
	}
	if len(cfg.Points) > 0 {
		transport.Mux().AddHandler(h.directProtocol(), h.serveDirect)
	}
	if cfg.Meet {
		transport.Mux().AddHandler(h.seenProtocol(), h.serveSeen)
		// The relay service signs the place it promises a peer. It gets a
		// key that signs that and nothing else. The transport keeps none.
		key, err := identity.PlaceSigner()
		if err == nil {
			h.meeting, err = relay.New(promising{transport, promised{transport.Peerstore(), transport.ID(), key}}, relay.WithResources(meetLimits), relay.WithACL(&callLimit{}))
		}
		if err != nil {
			_ = h.close()
			return nil, fmt.Errorf("start meeting point: %w", err)
		}
	}
	for _, a := range transport.Network().ListenAddresses() {
		if !cfg.Reach.Valid(a, false) {
			_ = h.close()
			return nil, ErrConfig
		}
		h.contact.Addrs = append(h.contact.Addrs, a.String())
	}
	if len(h.contact.Addrs) != len(addrs) {
		_ = h.close()
		return nil, ErrConfig
	}
	slices.Sort(h.contact.Addrs)
	// Candidate signatures bind every listener. Publish this handler only
	// after the complete endpoint has been established.
	if h.readiness != nil {
		transport.Mux().AddHandler(h.readinessProtocol(), h.serveStageProbe)
	}
	if h.retention != nil {
		transport.Mux().AddHandler(h.retentionProtocol(), h.serveStageProbe)
	}
	if h.backup != nil {
		h.backupInbound = make(chan struct{}, 2)
		transport.Mux().AddHandler(h.backupProtocol(), h.serveBackup)
	}
	if h.mailbox != nil {
		h.mailboxInbound = make(chan struct{}, 2)
		transport.Mux().AddHandler(h.mailboxProtocol(), h.serveMailbox)
	}
	if h.paper != nil {
		h.paperInbound = make(chan struct{}, 4)
		transport.Mux().AddHandler(h.paperProtocol(), h.servePaper)
	}
	if h.wasm != nil {
		h.wasmInbound = make(chan struct{}, 4)
		transport.Mux().AddHandler(wasmReadyProtocol, h.serveWasm)
		transport.Mux().AddHandler(wasmQueryProtocol, h.serveWasm)
	}
	if h.place != nil {
		h.placeInbound = make(chan struct{}, 4)
		transport.Mux().AddHandler(placeProtocol, h.servePlace)
	}
	if h.directory != nil {
		h.directoryInbound = make(chan struct{}, 4)
		transport.Mux().AddHandler(h.directoryProtocol(), h.serveDirectory)
	}
	if h.watch != nil {
		h.watchInbound = make(chan struct{}, 2)
		transport.Mux().AddHandler(h.watchProtocol(), h.serveWatch)
	}
	if len(cfg.Points) > 0 && !cfg.OutboundOnly {
		// Take calls that a point carries, then keep a place at the points.
		if err := transport.Network().Listen(carriedAddr); err != nil {
			_ = h.close()
			return nil, fmt.Errorf("listen through meeting points: %w", err)
		}
		h.held.renew = make(map[peer.ID]time.Time)
		h.held.seen = make(map[peer.ID]string)
		h.held.done = make(chan struct{})
		go h.hold()
	}
	if cfg.Remember != nil {
		h.remember = cfg.Remember
		h.recall(cfg.Met)
		transport.Network().Notify(&network.NotifyBundle{ConnectedF: h.noted})
		go h.rejoin()
	}
	if err := life.Err(); err != nil {
		_ = h.close()
		return nil, err
	}
	h.stopParent = context.AfterFunc(ctx, func() { _ = h.close() })
	return h, nil
}

func (h *Host) Contact() Contact {
	return Contact{PublicKey: bytes.Clone(h.contact.PublicKey), Addrs: slices.Clone(h.contact.Addrs)}
}

func (h *Host) Stats() Stats {
	if h.transport == nil {
		return Stats{}
	}
	return Stats{Enabled: h.ctx.Err() == nil, Connections: len(h.transport.Network().Conns()),
		Sent: h.sent.Load(), Received: h.received.Load(), Rejected: h.gate.rejected.Load(), Failed: h.failed.Load()}
}

func (h *Host) Disconnect(public ed25519.PublicKey) error {
	if h.transport == nil || h.ctx.Err() != nil {
		return ErrDisabled
	}
	id, err := peerID(public)
	if err != nil || h.gate.peers[id] == nil {
		return ErrDenied
	}
	return h.transport.Network().ClosePeer(id)
}

func (h *Host) Close() error {
	if h.transport == nil {
		return nil
	}
	h.stopParent()
	return h.close()
}

func (h *Host) NetworkID() string { return h.network }

// ValidateContact checks route syntax without dialing or adding a peer pin.
func ValidateContact(c Contact) error {
	if _, err := peerID(c.PublicKey); err != nil {
		return err
	}
	_, err := parseAddresses(c.Addrs, false)
	return err
}
