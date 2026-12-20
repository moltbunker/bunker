//go:build (darwin && cgo) || linux

package replicastore

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"bunker.local/node/internal/privatefs"
	"go.etcd.io/bbolt"
	"golang.org/x/sys/unix"
)

// FileSnapshotStore writes a directory named term-index-timestamp, initially
// with a .tmp suffix. Reject unrelated files, including its permission probe
// path, before giving the library any write access.
var snapshotName = regexp.MustCompile(`^[0-9]+-[0-9]+-[0-9]+(\.tmp)?$`)

// A closed set of database names lives under a private per-member directory.
// Take the lock before touching any existing files, including temporary
// snapshot paths. The lock is held until Raft and both databases stop.
func lockFolder(dir string) (*os.File, error) {
	if !privatefs.RuntimeDir(dir) {
		return nil, ErrConfig
	}
	fd, err := privatefs.OpenDir(dir)
	if err != nil {
		return nil, ErrConfig
	}
	f := os.NewFile(uintptr(fd), dir)
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = f.Close()
		return nil, ErrUnavailable
	}
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return ErrConfig
		}
		if path == dir {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return ErrConfig
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
			return ErrConfig
		}
		parts := strings.Split(strings.TrimPrefix(path, dir+"/"), "/")
		switch len(parts) {
		case 1:
			switch d.Name() {
			case "snapshots":
				if !d.IsDir() || !privatefs.RuntimeDir(path) {
					return ErrConfig
				}
			case "view.db", "raft.db":
				if !d.Type().IsRegular() || info.Mode().Perm() != 0600 {
					return ErrConfig
				}
			default:
				return ErrConfig
			}
		case 2:
			if !d.IsDir() || !snapshotName.MatchString(d.Name()) {
				return ErrConfig
			}
		case 3:
			if !d.Type().IsRegular() || (d.Name() != "state.bin" && d.Name() != "meta.json") {
				return ErrConfig
			}
		default:
			return ErrConfig
		}
		if !info.IsDir() && (!info.Mode().IsRegular() || st.Nlink != 1) {
			return ErrConfig
		}
		return nil
	})
	if err != nil {
		_ = f.Close()
		return nil, ErrConfig
	}
	return f, nil
}

const memberKey = "bunker/store/membership/v1"

// Inspect the existing files under the directory lock, before any writable
// open, permission probe or projection rebuild. raft-boltdb v2 initializes
// buckets on a writable open, even on an unrelated Bolt file. Its read-only
// Get assumes the conf bucket exists, so check that bucket explicitly.
func inspectMember(dir string, fingerprint []byte) (fresh bool, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, ErrConfig
	}
	if len(entries) == 0 {
		return true, nil
	}
	if !recognizedDB(filepath.Join(dir, "raft.db"), func(tx *bbolt.Tx) bool {
		conf := tx.Bucket([]byte("conf"))
		return conf != nil && bytes.Equal(conf.Get([]byte(memberKey)), fingerprint)
	}) {
		return false, ErrConfig
	}
	view := filepath.Join(dir, "view.db")
	if _, err := os.Lstat(view); !errors.Is(err, os.ErrNotExist) {
		if err != nil || !recognizedDB(view, func(tx *bbolt.Tx) bool {
			b := tx.Bucket(meta)
			return b != nil && len(b.Get(revision)) == 8 && tx.Bucket(rows) != nil
		}) {
			return false, ErrConfig
		}
	}
	return false, nil
}

func recognizedDB(path string, check func(*bbolt.Tx) bool) bool {
	db, err := bbolt.Open(path, 0600, &bbolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return false
	}
	err = db.View(func(tx *bbolt.Tx) error {
		if !check(tx) {
			return ErrConfig
		}
		return nil
	})
	return db.Close() == nil && err == nil
}
