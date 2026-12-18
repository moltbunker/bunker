//go:build darwin || linux

package p2p

import (
	"context"

	peeridentity "bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/recovery"
)

type BackupAction uint8

const (
	BackupPut BackupAction = iota + 1
	BackupRead
	BackupProve
	BackupChunkSize = 65536
)

// BackupService is installed only by an opted-in provider. Each request
// must match a locally accepted owner placement and live storage window.
type BackupService interface {
	MatchesBackup(string, *peeridentity.Identity) bool
	ExchangeBackup(context.Context, []byte, BackupRequest) ([]byte, error)
}

type BackupRequest struct {
	Action          BackupAction
	Hold, Challenge [32]byte
	Offset          uint32
	Data            []byte
}

func (r BackupRequest) Valid() bool {
	if r.Hold == ([32]byte{}) || r.Challenge == ([32]byte{}) || r.Offset%BackupChunkSize != 0 || r.Offset >= recovery.MaxObject {
		return false
	}
	switch r.Action {
	case BackupPut:
		return len(r.Data) > 0 && len(r.Data) <= BackupChunkSize && len(r.Data) <= recovery.MaxObject-int(r.Offset)
	case BackupRead:
		return len(r.Data) == 0
	case BackupProve:
		return len(r.Data) == 0 && r.Offset == 0
	}
	return false
}

func (r BackupRequest) replyValid(n int) bool {
	switch r.Action {
	case BackupPut:
		return n == 32
	case BackupRead:
		return n > 0 && n <= BackupChunkSize && n <= recovery.MaxObject-int(r.Offset)
	case BackupProve:
		return n > 0 && n <= recovery.MaxReceipt
	}
	return false
}
