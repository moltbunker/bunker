package main

import (
	"context"
	"log/slog"
	"slices"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/settlement"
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
	payments *settlement.Wallet
	checkers [][32]byte // additional public watcher keys for new paid placements
	// place sends one request about a place to a node and returns its word.
	place func(ctx context.Context, node p2p.Contact, op uint8, body []byte) (uint8, []byte, error)
	nodes []p2p.Contact // the signed list. Each entry is one machine
}

func localCheckerKeys(manifest string, pins []string) ([][32]byte, error) {
	if len(pins) == 0 {
		return nil, nil
	}
	if manifest == "" || len(pins) != 3 {
		return nil, settlement.ErrState
	}
	var keys [][32]byte
	for _, pin := range pins {
		var key [32]byte
		if !readerDigest(pin, &key) || !records.ValidIssuer(key[:]) || slices.Contains(keys, key) {
			return nil, settlement.ErrState
		}
		keys = append(keys, key)
	}
	return keys, nil
}

type paymentHost interface {
	localPayment(context.Context, *v1.LocalPaymentRequest) (*v1.LocalPaymentReply, error)
}

// placeSession hosts clones of agents that other computers deploy.
type placeSession interface {
	p2p.PlaceService
	Resume()
	Close()
}

var openPlaces func(ctx context.Context, profile, listen string, id *peer.Identity, log *slog.Logger) (placeSession, error)
