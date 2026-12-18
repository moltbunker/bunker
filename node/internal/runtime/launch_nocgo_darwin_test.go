//go:build darwin && !cgo

package runtime

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const launchChecksSupported = false

func TestRuntimeACLUnavailable(t *testing.T) {
	dir := scratch(t)
	data := []byte("fixture")
	w := workerImage{binary: filepath.Join(dir, "worker"), pin: sha256.Sum256(data), scratch: dir}
	if err := os.WriteFile(w.binary, data, 0500); err != nil {
		t.Fatal(err)
	}
	if p, err := w.prepare(t.Context()); p != nil || !errors.Is(err, ErrIsolation) {
		t.Fatal("staged a worker without extended ACL checks", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("left temporary staging data", err)
	}
}
