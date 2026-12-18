//go:build darwin || linux

package storage

import (
	"time"

	"bunker.local/node/internal/release"
)

// RejoinPin is operator input for an existing requester profile. The signed
// schedule comes only from the locally committed launch for this deployment.
type RejoinPin struct {
	Deployment            string
	Selection, Activation [32]byte
	Release               release.Verified
	Skew                  time.Duration
}
