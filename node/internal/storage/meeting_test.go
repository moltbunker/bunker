package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestKeptMeeting(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if raw, err := KeptMeeting(dir); err != nil || raw != nil {
		t.Fatal("a profile without a list", raw, err)
	}
	first, second := bytes.Repeat([]byte{1}, 300), bytes.Repeat([]byte{2}, maxMeetingBytes)
	for _, want := range [][]byte{first, second, first} {
		if err := KeepMeeting(dir, want); err != nil {
			t.Fatal(err)
		}
		if raw, err := KeptMeeting(dir); err != nil || !bytes.Equal(raw, want) {
			t.Fatal("kept list", len(raw), err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != meetingFile {
		t.Fatal("temporary files left behind", entries, err)
	}
	for _, bad := range [][]byte{nil, {}, make([]byte, maxMeetingBytes+1)} {
		if err := KeepMeeting(dir, bad); !errors.Is(err, ErrState) {
			t.Fatal("kept an empty or oversized list", err)
		}
	}
	if raw, err := KeptMeeting(dir); err != nil || !bytes.Equal(raw, first) {
		t.Fatal("a refused list replaced the kept one", err)
	}

	// A file someone else could have written, a link and a second name are
	// all refused instead of read.
	path := filepath.Join(dir, meetingFile)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := KeptMeeting(dir); !errors.Is(err, ErrUnsafe) {
		t.Fatal("read a list others may read or replace", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(dir, "second-name")); err != nil {
		t.Fatal(err)
	}
	if _, err := KeptMeeting(dir); !errors.Is(err, ErrUnsafe) {
		t.Fatal("read a list with a second name", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "second-name"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := KeptMeeting(dir); !errors.Is(err, ErrUnsafe) {
		t.Fatal("followed a link to a list", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, maxMeetingBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := KeptMeeting(dir); !errors.Is(err, ErrUnsafe) {
		t.Fatal("read an oversized list", err)
	}
}
