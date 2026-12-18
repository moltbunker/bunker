package storage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// A peer identity can be provisioned before the daemon's first boot. Record
// successful database enrollment separately so losing the database cannot
// silently discard the boot generation and one-use approval ledger. This is
// a local consistency check, not protection against whole-profile rollback.
const enrollmentFile = "node.enrolled"

type enrollment struct {
	established bool
	fingerprint []byte
}

func enrollmentAt(dir string) (enrollment, error) {
	path := filepath.Join(dir, enrollmentFile)
	info, err := checkPath(path, false)
	if errors.Is(err, fs.ErrNotExist) {
		// Earlier versions created these only after binding the peer. Even a
		// dangling link is evidence against initializing a fresh database.
		for _, name := range []string{"control-cli.key", "control-desktop.key", "control-lifecycle.key", "control.sock"} {
			if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
				return enrollment{established: true}, nil
			} else if !errors.Is(err, fs.ErrNotExist) {
				return enrollment{}, ErrUnsafe
			}
		}
		return enrollment{}, nil
	}
	if err != nil || info.Size() != sha256.Size {
		return enrollment{}, ErrUnsafe
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return enrollment{}, ErrUnsafe
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != sha256.Size {
		return enrollment{}, ErrUnsafe
	}
	mark := enrollment{established: true, fingerprint: make([]byte, sha256.Size)}
	if _, err := io.ReadFull(f, mark.fingerprint); err != nil {
		return enrollment{}, ErrState
	}
	return mark, nil
}

func (e enrollment) verify(ctx context.Context, db *sql.DB, head statedbHead) error {
	if !e.established {
		return nil
	}
	pin, err := peerPin(ctx, db)
	if err != nil || pin == nil || head.generation < 1 {
		return ErrState
	}
	fingerprint := sha256.Sum256(pin)
	if e.fingerprint != nil && !bytes.Equal(e.fingerprint, fingerprint[:]) {
		return ErrState
	}
	return nil
}

// The daemon holds the exclusive profile lock. Sync before announcing the
// peer or provisioning control keys. Incomplete temporary files have no role
// in recovery and are never mistaken for the installed fingerprint.
func recordEnrollment(dir string, pin ed25519.PublicKey) error {
	expected := sha256.Sum256(pin)
	old, err := enrollmentAt(dir)
	if err != nil {
		return err
	}
	if old.fingerprint != nil {
		if !bytes.Equal(old.fingerprint, expected[:]) {
			return ErrState
		}
		return nil
	}
	f, err := os.CreateTemp(dir, ".enrolling-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(expected[:])
	if err := errors.Join(writeErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if _, err := checkPath(f.Name(), false); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(dir, enrollmentFile)); err != nil {
		return err
	}
	return syncPath(dir)
}
