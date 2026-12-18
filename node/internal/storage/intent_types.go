package storage

import (
	"crypto/sha256"
	"errors"
)

var (
	ErrIntentMissing  = errors.New("deployment intent not found")
	ErrIntentConflict = errors.New("deployment intent conflict")
	ErrIntentInvalid  = errors.New("invalid deployment intent")
)

// Intent tracks a caller's deployment request. Pending means uncancelled.
// The signed activation and actual worker liveness are separate checks.
type Intent struct {
	caller, approvalID string
	ID                 string
	Digest             [sha256.Size]byte
	Revision           uint64
	Phase              string
	Leases             []string
}

const (
	IntentPending   = "pending"
	IntentCancelled = "cancelled"
	maxIntentLeases = 256
)
