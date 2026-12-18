package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenExisting(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, stateFile)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := OpenExisting(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := OpenExisting(t.Context(), dir); !errors.Is(err, ErrState) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("created database")
	}
	empty := privateDir(t)
	if err := os.WriteFile(filepath.Join(empty, stateFile), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExisting(t.Context(), empty); !errors.Is(err, ErrState) {
		t.Fatal("empty file", err)
	}
	s := mustOpen(t, dir)
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	r, err := OpenExisting(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if r.Generation() != s.Generation()+1 || r.Recovered() {
		t.Fatal("wrong lifecycle")
	}
}
