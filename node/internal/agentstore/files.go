//go:build (darwin && cgo) || linux

package agentstore

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"

	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/records"
	"golang.org/x/sys/unix"
)

func source(path string, limit int64) (*os.File, int64, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !privatefs.RuntimeDir(filepath.Dir(path)) {
		return nil, 0, ErrInvalid
	}
	f, err := privatefs.OpenFile(path)
	if err != nil {
		return nil, 0, ErrInvalid
	}
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 && st.Mode&07777 != 0400 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || !privatefs.Empty(f) || st.Size < 0 || st.Size > limit {
		_ = f.Close()
		return nil, 0, ErrInvalid
	}
	return f, st.Size, nil
}
func readSmall(path string, limit int64) ([]byte, error) {
	f, n, err := source(path, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, n+1)
	got, err := io.ReadFull(f, b)
	if int64(got) != n || (err != io.ErrUnexpectedEOF && err != io.EOF) {
		clear(b)
		return nil, ErrInvalid
	}
	return b[:n], nil
}
func privateDir(path string) error {
	if !privatefs.RuntimeDir(filepath.Dir(path)) {
		return ErrInvalid
	}
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return ErrInvalid
	}
	if !privatefs.RuntimeDir(path) {
		return ErrInvalid
	}
	return nil
}

// Write to an unguessable file and expose the requested name only after all
// authentication checks pass. Never replace an existing destination.
func output(ctx context.Context, path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	if filepath.Clean(path) != path || !privatefs.RuntimeDir(dir) {
		return ErrInvalid
	}
	parent, err := privatefs.OpenDir(dir)
	if err != nil {
		return ErrInvalid
	}
	defer unix.Close(parent)
	tmp := ".bunker-download-" + rand.Text()
	fd, err := unix.Openat(parent, tmp, unix.O_EXCL|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_WRONLY, 0600)
	if err != nil {
		return ErrInvalid
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer func() { _ = f.Close(); _ = unix.Unlinkat(parent, tmp, 0) }()
	if !privatefs.Empty(f) {
		return ErrInvalid
	}
	if err = write(f); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if f.Sync() != nil || f.Close() != nil || privatefs.RenameNew(parent, tmp, filepath.Base(path)) != nil || unix.Fsync(parent) != nil {
		return ErrInvalid
	}
	return nil
}

func (d *Device) remember(ctx context.Context, agent digest, c catalog, head digest) error {
	dir := filepath.Join(d.profile, "store-pins")
	if privateDir(dir) != nil {
		return ErrInvalid
	}
	path := filepath.Join(dir, Encode(d.owner)+"-"+Encode(agent))
	// Detect a stale or equivocal reply even if it is correctly signed.
	type pin struct {
		Revision uint64 `cbor:"1,keyasint"`
		Hash     digest `cbor:"2,keyasint"`
	}
	if _, err := os.Lstat(path); err == nil {
		raw, e := readSmall(path, 100)
		if e != nil {
			return e
		}
		p, e := records.DecodeUnsigned[pin](raw)
		if e != nil || p.Revision == 0 || c.Revision < p.Revision || c.Revision == p.Revision && head != p.Hash || c.Revision == p.Revision+1 && c.Previous != p.Hash {
			return ErrConflict
		}
		if c.Revision == p.Revision {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrInvalid
	}
	if c.Revision == 0 {
		return nil
	}
	buf, err := records.Canonical(pin{c.Revision, head})
	if err != nil {
		return ErrInvalid
	}
	stage := filepath.Join(dir, ".pin-"+rand.Text())
	if err := output(ctx, stage, func(w io.Writer) error { _, err := w.Write(buf); return err }); err != nil {
		return err
	}
	defer os.Remove(stage)
	if os.Rename(stage, path) != nil {
		return ErrInvalid
	}
	fd, err := privatefs.OpenDir(dir)
	if err != nil {
		return ErrInvalid
	}
	defer unix.Close(fd)
	if unix.Fsync(fd) != nil {
		return ErrInvalid
	}
	return nil
}
