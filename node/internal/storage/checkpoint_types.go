package storage

import "bunker.local/node/internal/policy"

type backupOperation uint8

const (
	inspectBackup backupOperation = iota + 1
	freezeBackup
	signBackup
)

type BackupStep string

const (
	BackupEncryption BackupStep = "encryption"
	BackupSignature  BackupStep = "signature"
	BackupRetention  BackupStep = "remote-retention"
)

type BackupProgress struct {
	Revision      uint64
	Draft, Signed policy.Digest
	WaitingFor    BackupStep
}
