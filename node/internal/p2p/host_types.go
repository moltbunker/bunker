//go:build darwin || linux

// Package p2p implements the explicitly invited transport. It stays on
// loopback unless a host is started with a wider reach.
// Transport authentication never grants access to the management plane.
package p2p

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync/atomic"

	peeridentity "bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/provider"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"
)

var (
	ErrDisabled = errors.New("peer transport disabled")
	ErrConfig   = errors.New("invalid peer transport configuration")
	ErrDenied   = errors.New("peer or address not invited")
	ErrProbe    = errors.New("authenticated peer probe failed")
	ErrBusy     = errors.New("peer operation capacity exhausted")
)

// LeaseAdmission is implemented by the provider's durable lease manager.
// A peer stream cannot reach unrelated storage or management operations.
type LeaseAdmission interface {
	Matches(string, *peeridentity.Identity, *provider.Advertiser) bool
	Reserve(context.Context, ed25519.PublicKey, []byte) ([]byte, error)
}

// ArtifactSource must authorize each authenticated requester, active lease,
// release and chunk, enforce transfer budgets and honor the context deadline.
// The transport never accepts a path or delegates filesystem access.
type ArtifactSource interface {
	// MatchesSource binds the serving network and local identity before any listener opens.
	MatchesSource(network string, identity *peeridentity.Identity) bool
	// Dialed is empty unless this host initiated the connection. Inbound
	// source ports can never establish a selected listener's identity.
	AllowsRecipient(key []byte, dialed string) bool
	Chunk(ctx context.Context, requester []byte, release [32]byte, index uint32) ([]byte, error)
}

// ReadinessService must check the exact held slot, receipt, current release
// and resource limits before probing a staged candidate. No guest-selected
// input, application route or activation request crosses this interface.
type ReadinessService interface {
	MatchesReadiness(network string, id *peeridentity.Identity) bool
	ProbeReady(ctx context.Context, requester []byte, p peeridentity.Probe) ([]byte, error)
}

// RetentionService checks the pinned public component and current hold for
// a remote copy. Its response is never accepted as a readiness claim.
type RetentionService interface {
	MatchesRetention(network string, id *peeridentity.Identity) bool
	ProbeRetention(ctx context.Context, requester []byte, p peeridentity.Probe) ([]byte, error)
}

// PaperService enforces the active release, lease, schedule, caller policy and
// query budget on every request. Transport authentication alone grants none.
type PaperService interface {
	MatchesPaper(network string, id *peeridentity.Identity) bool
	QueryPaper(ctx context.Context, requester []byte, request PaperRequest) ([]byte, error)
}

// PaperRequest contains the client's independently resolved public route.
// The transport fixes the protocol and takes both peers from the connection.
type PaperRequest struct {
	Agent, Release, Activation, Endpoint [32]byte
	Generation                           uint64
	Route                                string
	Input                                []byte
}

// WatchHandler must authorize the authenticated watcher and independently
// verify the report within the stream deadline. Delivery alone grants no rights.
type WatchHandler func(context.Context, ed25519.PublicKey, []byte) error

type Config struct {
	Enabled      bool
	Network      string
	Reach        loopback.Reach // zero keeps every address on this computer
	Listen       []string
	Invited      []ed25519.PublicKey
	OutboundOnly bool // no listeners or inbound transport connections
	Advertiser   *provider.Advertiser
	Leases       LeaseAdmission
	Artifacts    ArtifactSource
	Readiness    ReadinessService
	Retention    RetentionService
	Backup       BackupService
	Mailbox      MailboxService
	MailboxOnly  bool // dedicated storage provider, no compute offers or other services
	Paper        PaperService
	Wasm         WasmService
	Place        PlaceService // hosts clones that invited peers deploy here
	Directory    DirectoryService
	Watch        WatchHandler
	ProbeRelay   bool // serve only single-use authenticated challenges
	// Meet makes this host a meeting point: any peer may connect, hold a
	// place and be called through it. It runs no other service.
	Meet bool
	// Points are the listed meeting points this host holds a place at and
	// calls invited peers through. A point is pinned by key like a peer.
	Points []Contact
	// Remember makes this host keep the address at which it last reached
	// each invited peer directly, and go back there when the connection is
	// lost. It is called with the whole set every time a peer is reached,
	// so the caller can store it. Met is the set an earlier run stored.
	Remember func(met []Contact)
	Met      []Contact
}

type Contact struct {
	PublicKey ed25519.PublicKey
	Addrs     []string
}

type Stats struct {
	Enabled                          bool
	Connections                      int
	Sent, Received, Rejected, Failed uint64
}

type Host struct {
	transport              host.Host
	identity               *peeridentity.Identity
	advertiser             *provider.Advertiser
	leases                 LeaseAdmission
	artifacts              ArtifactSource
	readiness              ReadinessService
	retention              RetentionService
	backup                 BackupService
	backupInbound          chan struct{}
	mailbox                MailboxService
	mailboxInbound         chan struct{}
	paper                  PaperService
	paperInbound           chan struct{}
	wasm                   WasmService
	wasmInbound            chan struct{}
	place                  PlaceService
	placeInbound           chan struct{}
	directory              DirectoryService
	directoryInbound       chan struct{}
	watch                  WatchHandler
	watchInbound           chan struct{}
	network                string
	relay                  probeRelay
	ctx                    context.Context
	close                  func() error
	stopParent             func() bool
	contact                Contact
	probe                  protocol.ID
	gate                   *gate
	meeting                *relay.Relay
	held                   placesHeld
	met                    metPeers
	upgrades               upgrading
	remember               func([]Contact)
	forced                 byte // tests: the way to a direct connection, whatever the offers say
	calls                  chan struct{}
	sent, received, failed atomic.Uint64
}

// A one-token channel serializes peerstore address changes for each invited
// peer while allowing simultaneous streams on its established connection.
type gate struct {
	outboundOnly bool
	meet         bool
	reach        loopback.Reach
	peers        map[peer.ID]chan struct{}
	points       map[peer.ID][]ma.Multiaddr
	order        []peer.ID // points in listed order
	rejected     atomic.Uint64
}
