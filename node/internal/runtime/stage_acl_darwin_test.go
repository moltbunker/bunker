//go:build integration && darwin && cgo

package runtime

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStagedWorkerACL(t *testing.T) {
	worker := testWorker(t)
	for _, change := range []string{"directory", "snapshot"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			dir := worker.image.scratch
			mutated, exchanged := false, false
			// The production host-health check runs after snapshotting
			// and codesign verification but before the process starts.
			check := func() error {
				entries, err := os.ReadDir(dir)
				if err != nil || len(entries) != 1 || !entries[0].IsDir() {
					t.Fatal("expected one staged image", err)
				}
				path := filepath.Join(dir, entries[0].Name())
				if change == "snapshot" {
					path = filepath.Join(path, "worker")
				}
				testACL(t, path, "everyone allow write")
				mutated = true
				return nil
			}
			result, err := attempt(ctx, worker.image, check, func(io.WriteCloser, io.Reader) (*portablePaper, error) {
				exchanged = true
				return nil, ErrProtocol
			})
			if !mutated || exchanged || result != nil || !errors.Is(err, ErrIsolation) {
				t.Fatal("accepted modified staging permissions", err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Fatal("staging data retained on refusal", err)
			}
		})
	}
}
