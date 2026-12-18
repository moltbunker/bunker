package storage

import (
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
	"context"
)

type Backup struct {
	w          *Writer
	pin        recovery.Pin
	agreement  recovery.Agreement
	raw        []byte
	start, end int64
	busy       chan struct{}
}

type RetentionStatus struct {
	Copies    int
	Confirmed bool
	Until     int64
}

// BackupExchange is the local transport adapter. Read the object back
// independently and return a fresh provider signature for this challenge.
type BackupExchange func(context.Context, recovery.Hold, []byte, policy.Digest, func(context.Context) error) (readback, receipt []byte, err error)
