package storage

// ReleaseHistory counts public checkpoints by (network, agent), including
// revoked heads. Entries are the last sixteen local changes, newest first.
// A pre-upgrade checkpoint has no recoverable order relative to other imports.
type ReleaseHistory struct {
	Agents  uint32
	Entries []ReleaseEvent
}

// ReleaseEvent carries public identifiers only. Never authorize work from
// this diagnostic view. Independently validate the signed record and pin.
type ReleaseEvent struct {
	Network    string
	Agent      [32]byte
	Generation uint64
	Digest     [32]byte
	Kind       string
}
