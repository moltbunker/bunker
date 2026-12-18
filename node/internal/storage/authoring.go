package storage

import (
	"crypto/sha256"
	"encoding/hex"
)

// The profile writer serializes publication. A receipt contains a bounded
// public build result, never the source, compiler environment or keys.
const (
	buildIndex     = "build-operations.v1"
	maxBuildIndex  = 12 << 20
	maxBuildResult = 270 << 10
)

func (s *Store) BuildIndex() ([]byte, error) {
	raw, err := readKept(s.dir, buildIndex, maxBuildIndex)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	if len(raw) <= 32 || sha256.Sum256(raw[32:]) != [32]byte(raw) {
		return nil, ErrState
	}
	return raw[32:], nil
}
func (s *Store) SaveBuildIndex(data []byte) error {
	sum := sha256.Sum256(data)
	return writeKept(s.dir, buildIndex, maxBuildIndex, append(sum[:], data...))
}
func (s *Store) SaveBuildResult(data []byte) ([32]byte, error) {
	sum := sha256.Sum256(data)
	return sum, writeKept(s.dir, "build-result-"+hex.EncodeToString(sum[:]), maxBuildResult, data)
}
func (s *Store) BuildResult(sum [32]byte) ([]byte, error) {
	data, err := readKept(s.dir, "build-result-"+hex.EncodeToString(sum[:]), maxBuildResult)
	if err != nil || len(data) == 0 || sha256.Sum256(data) != sum {
		return nil, ErrState
	}
	return data, nil
}
