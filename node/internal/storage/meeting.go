package storage

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The signed meeting point list a profile last adopted. It lives beside the
// database so a lost or reset database cannot hand the node back to an
// older list. This is a local check, not protection against whole-profile
// rollback.
const (
	meetingFile     = "meeting-points.cbor"
	nodesFile       = "hosting-nodes.cbor"
	maxMeetingBytes = 2048
)

// KeptMeeting returns the kept list, or nil when the profile has none. The
// caller verifies the signature before using a byte of it.
func KeptMeeting(dir string) ([]byte, error) {
	return readKept(dir, meetingFile, maxMeetingBytes)
}

// KeepMeeting replaces the kept list with bytes the caller has verified. The
// daemon holds the exclusive profile lock. A crash leaves the old list or
// the new one, never a part of either.
func KeepMeeting(dir string, signed []byte) error {
	return writeKept(dir, meetingFile, maxMeetingBytes, signed)
}

// KeptNodes and KeepNodes do the same for the signed list of nodes that
// host clones for other computers.
func KeptNodes(dir string) ([]byte, error) {
	return readKept(dir, nodesFile, maxMeetingBytes)
}

func KeepNodes(dir string, signed []byte) error {
	return writeKept(dir, nodesFile, maxMeetingBytes, signed)
}

// readKept reads a small private file of the profile, or nil when there is
// none. A file that someone else could have written or swapped is refused.
func readKept(dir, name string, limit int64) ([]byte, error) {
	path := filepath.Join(dir, name)
	info, err := checkPath(path, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil || info.Size() < 1 || info.Size() > limit {
		return nil, ErrUnsafe
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, ErrUnsafe
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, ErrState
	}
	return raw, nil
}

func writeKept(dir, name string, limit int64, data []byte) error {
	if len(data) < 1 || int64(len(data)) > limit {
		return ErrState
	}
	f, err := os.CreateTemp(dir, ".keeping-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if _, err := checkPath(f.Name(), false); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncPath(dir)
}
