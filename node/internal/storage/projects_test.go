package storage

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestProjectReceiptBounds(t *testing.T) {
	dir := privateDir(t)
	s := mustOpen(t, dir)
	key, input, identity := [32]byte{1}, [32]byte{2}, [32]byte{3}
	_, record, err := s.ProjectReceipt(key, input)
	if err != nil || record == nil || record(identity) != nil || record(identity) == nil {
		t.Fatal("record should be single use")
	}
	path := filepath.Join(dir, projectLog)
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) != projectRecord+sha256.Size {
		t.Fatal("bad receipt")
	}
	raw[0] ^= 1
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ProjectReceipt(key, input); !errors.Is(err, ErrState) {
		t.Error("accepted a corrupted receipt")
	}
	raw[0] ^= 1
	data := make([]byte, maxProjectLog-sha256.Size)
	copy(data, raw[:projectRecord])
	sum := sha256.Sum256(data)
	if err := os.WriteFile(path, append(data, sum[:]...), 0600); err != nil {
		t.Fatal(err)
	}
	if got, record, err := s.ProjectReceipt(key, input); got != identity || record != nil || err != nil {
		t.Fatal("lost prior result at limit")
	}
	if _, _, err := s.ProjectReceipt(identity, input); !errors.Is(err, ErrProjectLimit) {
		t.Fatal("no receipt cap")
	}
}
