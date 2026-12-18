package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDaemonRefusesLostDatabase(t *testing.T) {
	dir := testDirectory(t)
	path := filepath.Join(dir, "node")
	original := start(t, path, false)
	original.stop(t, syscall.SIGTERM)
	db := filepath.Join(path, "node.sqlite")
	saved := filepath.Join(dir, "stopped.sqlite")
	if err := os.Rename(db, saved); err != nil {
		t.Fatal(err)
	}
	expectRefusal(t, dir, "storage_unavailable", "--profile", path)
	for _, suffix := range []string{"", "-wal", "-shm", ".bunker-stage"} {
		if _, err := os.Lstat(db + suffix); !os.IsNotExist(err) {
			t.Fatal("created a database during refusal")
		}
	}
	if err := os.Rename(saved, db); err != nil {
		t.Fatal(err)
	}
	restored := start(t, path, false)
	restored.stop(t, syscall.SIGTERM)
	if restored.generation != original.generation+1 {
		t.Fatal("database loss reset or advanced the generation")
	}
}
