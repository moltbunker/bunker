//go:build darwin || linux

package p2p

import (
	"context"
	"sync"
	"time"

	provider "bunker.local/node/internal/identity/peer"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	maxReservations = 4
	MaxProbeTTL     = provider.MaxProbeTTL
)

// Ticket is an address for one challenge. The expected client must still sign.
type Ticket struct {
	ID        [32]byte `cbor:"1,keyasint"`
	ExpiresMS int64    `cbor:"2,keyasint"`
}

// Reservation retains a single outbound stream for a provider behind NAT.
type Reservation struct {
	ticket Ticket
	cancel context.CancelFunc
	done   chan struct{}
}

func (r *Reservation) Ticket() Ticket        { return r.ticket }
func (r *Reservation) Done() <-chan struct{} { return r.done }
func (r *Reservation) Close() error {
	r.cancel()
	<-r.done
	return nil
}

type probeRelay struct {
	mu     sync.Mutex
	slots  map[[32]byte]*slot
	active sync.WaitGroup
}

type slot struct {
	stream   network.Stream
	client   peer.ID
	expires  time.Time
	ready    chan struct{}
	used     bool
	binding  provider.ProbeBinding
	response chan []byte
}
