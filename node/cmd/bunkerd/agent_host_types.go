//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"context"
	"log/slog"
	"sync"
)

const (
	agentFolder     = "agents"
	agentRecordFile = "agent.json"
	agentWishFile   = "running"
	agentFollowFile = "follow.json"
	maxAgentRecord  = 32 << 10
)

// agentRecord is written once, after the private provider profiles exist. It
// marks a complete draft. The signed release and activation live beside it.
type agentRecord struct {
	Version   int       `json:"version"`
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Request   string    `json:"request_sha256"`
	Owner     string    `json:"owner"`
	Component string    `json:"component"`
	Release   string    `json:"release"`
	Payload   []byte    `json:"payload"`
	Endpoints [6]string `json:"endpoints"`
	Routes    []string  `json:"routes"`
	Created   int64     `json:"created"`
	Expires   int64     `json:"expires"`
	// Where the deploying computer fetched the source. Display only.
	Source string `json:"source,omitempty"`
}

// agentFollow is what the owner asked the daemon to look for, and the newest
// other version that was looked at. It is kept beside the record, which is
// never rewritten. Nothing here changes what runs.
type agentFollow struct {
	Follow string `json:"follow"`
	Update string `json:"update,omitempty"`
	Built  bool   `json:"built,omitempty"`
}

type hostedAgent struct {
	siteURL     string
	dir         string
	record      agentRecord
	keys        fleetKeys
	id, release [32]byte
	// The most memory one clone of this agent may take at a time.
	worst uint64
	// Where the clones run, for an agent on nodes. Nil for one that runs here.
	place *fleetPlace
	// change admits one operation at a time. Hold it before the host lock.
	change chan struct{}

	// The host lock guards these.
	follow     agentFollow
	data       *agentData // nil until the owner signs who holds the data key
	signed     bool
	activation []byte // digest of a verified activation, empty before
	expired    bool
	run        *agentRun
}

type agentRun struct {
	fleet *fleetSupervisor
	stop  context.CancelFunc
	done  chan struct{}
	// A persisted change wakes the owner's delivery loop or a provider's
	// expiry timer. The file survives a restart.
	paidWake chan struct{}
}

// agentHost owns every clone of this daemon. Lock order is change, host lock,
// then a supervisor's lock. No file or network work happens under the latter
// two.
type agentHost struct {
	life     context.Context
	end      context.CancelFunc
	root     string
	exe      string
	log      *slog.Logger
	creating chan struct{}
	// Measures the memory that new work may plan on.
	free func(context.Context) (uint64, bool)
	// Reaches the nodes that host clones for this daemon's agents.
	net agentNet
	// What happened to the agents here, for the owner to read.
	history *agentHistory

	mu      sync.Mutex
	agents  map[[32]byte]*hostedAgent
	cursor  uint64
	changed chan struct{}
	runs    sync.WaitGroup
	closed  bool
	// Looks for new versions of the agents that follow their repository.
	look func(context.Context)
	turn uint32
}
