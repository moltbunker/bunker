package rpc

import (
	"path/filepath"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

// The device number can only narrow the OS peer's foreground terminal.
// A request can select an owner.vault, never a terminal path or command.
func CheckRecoveryKitRequest(q *v1.RecoveryKitRequest) error {
	if q == nil || q.Header == nil || !validSnapshotHeader(q.Header, q.Generation) || q.TerminalDevice == 0 || q.TerminalDevice == ^uint32(0) ||
		q.Selection != "" && (!selectedPath(q.Selection) || filepath.Base(q.Selection) != "owner.vault") {
		return ErrControl
	}
	switch q.Action {
	case v1.RecoveryKitRequest_ACTION_MAKE, v1.RecoveryKitRequest_ACTION_CHECK, v1.RecoveryKitRequest_ACTION_RESTORE:
		return nil
	default:
		return ErrControl
	}
}
