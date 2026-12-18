package storage

import (
	"bytes"
	"errors"

	"bunker.local/node/internal/settings"
)

var (
	ErrLeaseConflict = errors.New("lease identity or slot already consumed")
	ErrLeaseCapacity = errors.New("insufficient durable reservation capacity")
	ErrLeaseClock    = errors.New("provider lease clock rollback")
	ErrLeaseCommit   = errors.New("uncertain provider lease commit")
)

// LeaseRecord is a provider-side reservation. The caller must independently
// verify both signatures and every indexed field on admission and recovery.
type LeaseRecord struct {
	ID, Network, Deployment, Job          string
	Provider, Requester, Agent, OfferHash [32]byte
	Slot                                  uint32
	Generation                            uint64
	StartsMS, EndsMS, AcceptedMS          int64
	Reserved                              settings.Limits
	Proposal, Receipt                     []byte
}

func (l LeaseRecord) Equal(other LeaseRecord) bool {
	return l.ID == other.ID && l.Network == other.Network && l.Deployment == other.Deployment && l.Job == other.Job &&
		l.Provider == other.Provider && l.Requester == other.Requester && l.Agent == other.Agent && l.OfferHash == other.OfferHash &&
		l.Slot == other.Slot && l.Generation == other.Generation && l.StartsMS == other.StartsMS && l.EndsMS == other.EndsMS &&
		l.AcceptedMS == other.AcceptedMS && l.Reserved == other.Reserved &&
		bytes.Equal(l.Proposal, other.Proposal) && bytes.Equal(l.Receipt, other.Receipt)
}
