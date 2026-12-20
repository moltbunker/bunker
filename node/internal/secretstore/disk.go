//go:build (darwin && cgo) || linux

package secretstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"time"

	"bunker.local/node/internal/privatefs"
	"golang.org/x/sys/unix"
)

const head = "current"

type operation int

const (
	initialize operation = iota
	readOnly
	update
)

// A new descriptor per operation makes flock serialize concurrent requests
// from this handle as well as other handles and processes. Never retain a
// grant between requests. A detached or replaced directory fails closed.
func (s *Store) transact(ctx context.Context, op operation, fn func(vault) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := privatefs.OpenDir(s.dir)
	if err != nil {
		return ErrStorage
	}
	dir := os.NewFile(uintptr(fd), s.dir)
	defer dir.Close()
	if err := lock(ctx, fd); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ErrClosed
	}
	if !s.sameDir(fd) {
		return ErrStorage
	}
	marker, digest, err := readFile(fd, head, sha256.Size)
	if errors.Is(err, unix.ENOENT) && op == initialize {
		if _, err = dir.Readdirnames(1); !errors.Is(err, io.EOF) {
			return ErrStorage
		}
		return s.commit(ctx, fd, vault{}, diskFile{}, diskFile{})
	}
	if err != nil || len(digest) != sha256.Size {
		return ErrStorage
	}
	body, raw, err := readFile(fd, blobName(digest), maxSealed)
	if err != nil || sha256.Sum256(raw) != [32]byte(digest) {
		return ErrStorage
	}
	v, plain, err := s.openSealed(raw)
	if err != nil {
		return err
	}
	defer clear(plain)
	if err := ctx.Err(); err != nil {
		return err
	}
	if fn != nil {
		if err := fn(v); err != nil {
			return err
		}
	}
	if op != update {
		return nil
	}
	return s.commit(ctx, fd, v, marker, body)
}

func lock(ctx context.Context, fd int) error {
	wait, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if err != unix.EWOULDBLOCK && err != unix.EINTR {
			return ErrStorage
		}
		select {
		case <-wait.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return ErrBusy
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func same(a, b unix.Stat_t) bool { return a.Dev == b.Dev && a.Ino == b.Ino }

func (s *Store) sameDir(fd int) bool {
	var opened, live unix.Stat_t
	return privatefs.RuntimeDir(s.dir) && unix.Fstat(fd, &opened) == nil &&
		unix.Lstat(s.dir, &live) == nil && same(s.root, opened) && same(s.root, live)
}

func blobName(digest []byte) string { return "sealed-" + hex.EncodeToString(digest) }

type diskFile struct {
	name string
	stat unix.Stat_t
}

func (f diskFile) matches(fd int) bool {
	var live unix.Stat_t
	return unix.Fstatat(fd, f.name, &live, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		same(f.stat, live) && live.Uid == uint32(os.Geteuid()) &&
		live.Mode == unix.S_IFREG|0600 && live.Nlink == 1 &&
		f.stat.Size == live.Size && f.stat.Mtim == live.Mtim && f.stat.Ctim == live.Ctim
}

func (f diskFile) remove(fd int) bool {
	return f.matches(fd) && unix.Unlinkat(fd, f.name, 0) == nil
}

func readFile(dir int, name string, limit int64) (diskFile, []byte, error) {
	d := diskFile{name: name}
	if err := unix.Fstatat(dir, name, &d.stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return diskFile{}, nil, err
	}
	if !d.matches(dir) || d.stat.Size <= 0 || d.stat.Size > limit {
		return diskFile{}, nil, ErrStorage
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return diskFile{}, nil, ErrStorage
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var opened unix.Stat_t
	if unix.Fstat(fd, &opened) != nil || !same(opened, d.stat) || !privatefs.Empty(f) {
		return diskFile{}, nil, ErrStorage
	}
	data := make([]byte, d.stat.Size)
	if _, err := io.ReadFull(f, data); err != nil || !d.matches(dir) {
		return diskFile{}, nil, ErrStorage
	}
	return d, data, nil
}

func create(dir int, name string, raw []byte) (diskFile, error) {
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_EXCL|unix.O_CREAT|unix.O_CLOEXEC, 0600)
	if err != nil {
		return diskFile{}, ErrStorage
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	d := diskFile{name: name}
	if !privatefs.Empty(f) {
		return diskFile{}, ErrStorage
	}
	_, err = f.Write(raw)
	if unix.Fstat(fd, &d.stat) != nil || !d.matches(dir) {
		return diskFile{}, ErrStorage
	}
	if err != nil || d.stat.Size != int64(len(raw)) || f.Sync() != nil {
		d.remove(dir)
		return diskFile{}, ErrStorage
	}
	return d, nil
}

// First make the new ciphertext durable. The atomic head change is the
// commit point. Only remove the old ciphertext after the directory sync.
// A crash can leave an orphan, but the reader never falls back to one.
func (s *Store) commit(ctx context.Context, fd int, v vault, oldHead, oldBody diskFile) error {
	raw, err := s.seal(v)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	body, err := create(fd, blobName(digest[:]), raw)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			body.remove(fd)
		}
	}()
	marker, err := create(fd, ".current-"+rand.Text(), digest[:])
	if err != nil {
		return err
	}
	defer marker.remove(fd)
	if unix.Fsync(fd) != nil || !s.sameDir(fd) || !marker.matches(fd) || !body.matches(fd) {
		return ErrStorage
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if oldHead.name == "" {
		err = privatefs.RenameNew(fd, marker.name, head)
	} else {
		if !oldHead.matches(fd) || !oldBody.matches(fd) {
			return ErrStorage
		}
		err = unix.Renameat(fd, marker.name, fd, head)
	}
	if err != nil {
		return ErrStorage
	}
	published = true
	if unix.Fsync(fd) != nil {
		return ErrStorage
	}
	if oldBody.name != "" && (!oldBody.remove(fd) || unix.Fsync(fd) != nil) {
		return ErrStorage
	}
	return nil
}
