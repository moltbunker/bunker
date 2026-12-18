package storage

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
)

// CheckpointJournal is the trusted local recovery interface. The private
// inbox never exports its Writer or a general event or dispatch method.
type CheckpointJournal interface {
	BackupStatus(context.Context, recovery.Pin, []byte) (BackupProgress, error)
	FreezeCheckpoint(context.Context, recovery.Pin, []byte) (policy.Digest, error)
	SignCheckpoint(context.Context, recovery.Pin, []byte, policy.Digest, ed25519.PrivateKey) (recovery.Object, error)
	BeginBackup(context.Context, recovery.Pin, []byte, recovery.Agreement) (*Backup, error)
	Restore(context.Context, RestoreHead, []recovery.Link, *ecdh.PrivateKey) error
	RestoreFrom(context.Context, RestoreHead, *ecdh.PrivateKey, RestoreSource) error
}

func (i *PrivateInbox) Checkpoints() CheckpointJournal {
	return i.writer
}
