//go:build darwin || linux

package peer

import (
	"time"

	"bunker.local/node/internal/manifest"
)

const (
	offerDomain   = "bunker/provider-offer"
	MaxOfferBytes = 1024
	MaxOfferTTL   = 15 * time.Second
)

// OfferCapacity reports spare resources as an upper bound. Only a separate
// reservation can secure any of these resources for a requester.
type OfferCapacity struct {
	MaxJobs               uint32 `cbor:"1,keyasint"`
	MemoryBytes           uint64 `cbor:"2,keyasint"`
	StorageBytes          uint64 `cbor:"3,keyasint"`
	TrafficBytesPerSecond uint64 `cbor:"4,keyasint"`
}

type OfferTerms struct {
	Limits            manifest.Limits `cbor:"1,keyasint"`
	WorkerMemoryBytes uint64          `cbor:"2,keyasint"`
	RetentionSeconds  uint64          `cbor:"3,keyasint"`
}

type ResourceOffer struct {
	Network          string        `cbor:"1,keyasint"`
	Provider         [32]byte      `cbor:"2,keyasint"`
	Requester        [32]byte      `cbor:"3,keyasint"`
	Nonce            [32]byte      `cbor:"4,keyasint"`
	IssuedMS         int64         `cbor:"5,keyasint"`
	ExpiresMS        int64         `cbor:"6,keyasint"`
	Capacity         OfferCapacity `cbor:"7,keyasint"`
	Terms            OfferTerms    `cbor:"8,keyasint"`
	Interface        string        `cbor:"9,keyasint"`
	Role             string        `cbor:"10,keyasint"`
	Privacy          string        `cbor:"11,keyasint"`
	ProviderClass    string        `cbor:"12,keyasint"`
	ChargeMicrounits uint64        `cbor:"13,keyasint"`
}

type offerRecord struct {
	Domain string        `cbor:"1,keyasint"`
	Major  uint64        `cbor:"2,keyasint"`
	Body   ResourceOffer `cbor:"3,keyasint"`
}
