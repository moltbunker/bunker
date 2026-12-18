package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/records"
	"github.com/spf13/cobra"
)

var errTransport = errors.New("peer transport unavailable")

type peerOptions struct {
	network     string
	reach       string
	listen      []string
	invites     []string
	probe       []string
	showContact bool

	meetingList, meetingIssuer string
	meet, probeThrough         bool
	nodeList, nodeIssuer       string
}

func (o *peerOptions) flags(c *cobra.Command) {
	f := c.Flags()
	f.StringVar(&o.network, "network", "", "Local peer network ID")
	f.StringVar(&o.reach, "reach", "", "How far peer addresses may go: local (this computer, the default) or network (other computers, identity checks only)")
	f.StringArrayVar(&o.listen, "listen", nil, "QUIC or TCP multiaddress to listen on, with the exact IPv4 address (repeatable)")
	f.StringArrayVar(&o.invites, "invite", nil, "Independently pinned peer public key in lowercase hex (repeatable)")
	f.StringArrayVar(&o.probe, "probe-at", nil, "Probe the sole invited peer at this multiaddress on startup (repeatable)")
	f.StringVar(&o.meetingIssuer, "meeting-issuer", "", "Independently pinned key that signs the meeting point list, in lowercase hex (needs --reach network)")
	f.StringVar(&o.meetingList, "meeting-points", "", "Absolute path of a signed meeting point list to adopt if it is newer than the one this profile keeps")
	f.StringVar(&o.nodeIssuer, "nodes-issuer", "", "Independently pinned key that signs the list of hosting nodes, in lowercase hex (needs --network wasm and --reach network)")
	f.StringVar(&o.nodeList, "nodes", "", "Absolute path of a signed list of hosting nodes to adopt if it is newer than the one this profile keeps")
	f.BoolVar(&o.meet, "meet", false, "Run as a meeting point: any peer may connect, hold a place and be called through this node, and nothing else is served")
	f.BoolVar(&o.probeThrough, "probe-through", false, "Reach the sole invited peer through the meeting points on startup")
	f.BoolVar(&o.showContact, "show-contact", false, "Print the public peer key and local listen addresses on startup")
}

func (o peerOptions) config() (p2p.Config, error) {
	var cfg p2p.Config
	if o.network == "" && o.reach == "" && len(o.listen)+len(o.invites)+len(o.probe) == 0 && !o.meet && !o.probeThrough && o.nodeIssuer+o.nodeList == "" {
		return cfg, nil
	}
	// A computer that only deploys to the listed nodes calls them. It needs
	// no listener, and the list names its peers.
	deploys := o.nodeIssuer != ""
	if (o.nodeList != "" && !deploys) || (deploys && (o.network != "wasm" || o.reach != "network" || o.meet)) {
		return p2p.Config{}, errTransport
	}
	switch o.reach {
	case "", "local":
	case "network":
		cfg.Reach = loopback.Network
	default:
		return p2p.Config{}, errTransport
	}
	// A meeting point invites nobody. Everyone else names at least one peer.
	if !records.ValidNetwork(o.network) || (len(o.listen) < 1 && !deploys) || len(o.listen) > 2 || len(o.invites) > 16 ||
		(len(o.invites) < 1 && !o.meet && !deploys) || len(o.probe) > 2 || ((len(o.probe) > 0 || o.probeThrough) && len(o.invites) != 1) ||
		(o.meet && (o.probeThrough || o.meetingList != "" || o.meetingIssuer != "")) ||
		(o.probeThrough && o.meetingIssuer == "") {
		return p2p.Config{}, errTransport
	}
	cfg.Meet = o.meet
	seen := make(map[string]bool)
	for _, pin := range o.invites {
		if len(pin) != 64 || seen[pin] {
			return p2p.Config{}, errTransport
		}
		raw, err := hex.DecodeString(pin)
		if err != nil || !records.ValidIssuer(raw) || hex.EncodeToString(raw) != pin {
			return p2p.Config{}, errTransport
		}
		seen[pin] = true
		cfg.Invited = append(cfg.Invited, ed25519.PublicKey(raw))
	}
	cfg.Enabled = true
	cfg.Network = o.network
	cfg.Listen = o.listen
	cfg.OutboundOnly = len(o.listen) == 0
	return cfg, nil
}

func (o peerOptions) start(lifetime, startup context.Context, cfg p2p.Config, id *peer.Identity, log *slog.Logger) (*p2p.Host, error) {
	h, err := p2p.Start(lifetime, id, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errTransport, err)
	}
	if len(o.probe) > 0 {
		check, cancel := context.WithTimeout(startup, 5*time.Second)
		transport, err := h.Probe(check, p2p.Contact{PublicKey: cfg.Invited[0], Addrs: o.probe})
		cancel()
		if err != nil {
			_ = h.Close()
			return nil, fmt.Errorf("%w: %w", errTransport, err)
		}
		log.InfoContext(startup, "peer_verified", slog.String("transport", transport))
	}
	if len(cfg.Points) > 0 {
		// Say once when this node can be called through a meeting point.
		go func() {
			tick := time.NewTicker(250 * time.Millisecond)
			defer tick.Stop()
			for h.Places() == 0 {
				select {
				case <-lifetime.Done():
					return
				case <-tick.C:
				}
			}
			log.InfoContext(lifetime, "meeting_place_held", slog.Int("points", h.Places()))
		}()
	}
	if o.probeThrough {
		check, cancel := context.WithTimeout(startup, 12*time.Second)
		transport, err := h.ProbeThrough(check, cfg.Invited[0])
		cancel()
		if err != nil {
			_ = h.Close()
			return nil, fmt.Errorf("%w: %w", errTransport, err)
		}
		log.InfoContext(startup, "peer_verified", slog.String("transport", transport))
		// Then look for a way that needs no point. A node first has to hear
		// from its points where they see it. Staying on the point is not a
		// failure.
		go func() {
			tick := time.NewTicker(100 * time.Millisecond)
			defer tick.Stop()
			for wait := time.Now().Add(5 * time.Second); h.Seen() == "" && time.Now().Before(wait); {
				select {
				case <-lifetime.Done():
					return
				case <-tick.C:
				}
			}
			if transport, err := h.Direct(lifetime, cfg.Invited[0]); err == nil {
				log.InfoContext(lifetime, "peer_direct", slog.String("transport", transport))
			} else if lifetime.Err() == nil {
				log.InfoContext(lifetime, "peer_carried")
			}
		}()
	}
	if o.showContact {
		var addresses []string
		if cfg.Enabled {
			addresses = h.Contact().Addrs
		}
		log.InfoContext(startup, "contact", slog.String("public_key", hex.EncodeToString(id.Public())), slog.Any("addresses", addresses))
	}
	return h, nil
}
