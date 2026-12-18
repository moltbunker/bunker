package storage

import (
	"crypto/sha256"
	"errors"
)

// Project creation shares the control service's commit slot and the profile
// writer lock. Each record contains only digests of the caller and request ID,
// the requested inputs, and the staged directory identity. Never evict a key
// and silently allow a replay to create a second project.
const (
	projectLog    = "project-receipts.v1"
	projectRecord = 3 * sha256.Size
	maxProjectLog = 4096*projectRecord + sha256.Size
)

var (
	ErrProjectConflict = errors.New("project request changed")
	ErrProjectLimit    = errors.New("project receipt limit reached")
)

// ProjectReceipt returns a prior directory identity or a one-use recorder
// for a new request. The caller must hold the commit slot through publication.
func (s *Store) ProjectReceipt(key, input [32]byte) ([32]byte, func([32]byte) error, error) {
	var zero [32]byte
	data, err := readKept(s.dir, projectLog, maxProjectLog)
	if err != nil {
		return zero, nil, ErrState
	}
	if len(data) != 0 {
		if len(data) < projectRecord+sha256.Size || (len(data)-sha256.Size)%projectRecord != 0 {
			return zero, nil, ErrState
		}
		records, digest := data[:len(data)-sha256.Size], data[len(data)-sha256.Size:]
		if sha256.Sum256(records) != [32]byte(digest) {
			return zero, nil, ErrState
		}
		data = records
	}
	for rest := data; len(rest) > 0; rest = rest[projectRecord:] {
		if [32]byte(rest) != key {
			continue
		}
		if [32]byte(rest[32:]) != input {
			return zero, nil, ErrProjectConflict
		}
		return [32]byte(rest[64:]), nil, nil
	}
	if len(data)+sha256.Size == maxProjectLog {
		return zero, nil, ErrProjectLimit
	}
	recorded := false
	return zero, func(identity [32]byte) error {
		if recorded {
			return ErrState
		}
		recorded = true
		data = append(data, key[:]...)
		data = append(data, input[:]...)
		data = append(data, identity[:]...)
		digest := sha256.Sum256(data)
		return writeKept(s.dir, projectLog, maxProjectLog, append(data, digest[:]...))
	}, nil
}
