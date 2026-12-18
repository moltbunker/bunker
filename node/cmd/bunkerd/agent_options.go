package main

import (
	"context"
	"log/slog"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
)

// agentSession hosts agents for one daemon boot. Close stops every clone but
// keeps the owner's wish to run them, so the next boot brings them back.
type agentSession interface {
	api.AgentHost
	Resume()
	Close()
}

// Only a daemon built with the pinned isolated worker installs this.
var openAgents func(ctx context.Context, profile string, net agentNet, log *slog.Logger) (agentSession, error)

// agentNet is how this daemon reaches the nodes that host clones for
// others. Both are unset for a daemon that keeps its agents to itself.
type agentNet struct {
	// place sends one request about a place to a node and returns its word.
	place func(ctx context.Context, node p2p.Contact, op uint8, body []byte) (uint8, []byte, error)
	nodes []p2p.Contact // the signed list. Each entry is one machine
}

// placeSession hosts clones of agents that other computers deploy.
type placeSession interface {
	p2p.PlaceService
	Resume()
	Close()
}

var openPlaces func(ctx context.Context, profile, listen string, id *peer.Identity, log *slog.Logger) (placeSession, error)
