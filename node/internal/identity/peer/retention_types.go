//go:build darwin || linux

package peer

import "errors"

const (
	MaxRetentionBytes      = 1024
	RetentionComponentSize = 29083
	retentionDomain        = "bunker/paper-retention"
)

var ErrRetention = errors.New("invalid or expired paper retention acknowledgement")

type retentionRecord struct {
	probeFields
	Component       [32]byte `cbor:"12,keyasint"`
	Size            uint64   `cbor:"13,keyasint"`
	RetainedUntilMS int64    `cbor:"14,keyasint"`
}
