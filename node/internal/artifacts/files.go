package artifacts

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

type identity struct{ device, inode uint64 }

func identify(st *unix.Stat_t) identity { return identity{uint64(st.Dev), uint64(st.Ino)} }

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC

func private(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Uid == uint32(os.Geteuid()) && st.Mode&0o7777 == 0o700 && st.Nlink != 0
}

func checkDirectory(dir *os.File) error {
	var st unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &st) != nil || !private(&st) {
		return ErrUnsafe
	}
	return nil
}

func walkDirectory(ctx context.Context, path string) (*os.File, error) {
	if path == "/" || len(path) >= unix.PathMax || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.IndexByte(path, 0) >= 0 {
		return nil, ErrUnsafe
	}
	if runtime.GOOS == "darwin" && (strings.HasPrefix(path, "/tmp/") || strings.HasPrefix(path, "/var/")) {
		path = "/private" + path
	}
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	parts := strings.Split(path[1:], "/")
	for i, name := range parts {
		if err := ctx.Err(); err != nil {
			unix.Close(fd)
			return nil, err
		}
		next, err := unix.Openat(fd, name, dirFlags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, ErrUnsafe
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) ||
			(st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0) || (i == len(parts)-1 && !private(&st)) {
			unix.Close(fd)
			return nil, ErrUnsafe
		}
	}
	return os.NewFile(uintptr(fd), "artifacts"), nil
}

func openDirectory(ctx context.Context, path string) (*os.File, error) {
	dir, err := walkDirectory(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = dir.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, ErrUnsafe
	}
	return dir, nil
}

// A moved directory still passes fstat and retains its lock. Check the
// restart path without following links or taking a second lock. Never read
// objects through the new descriptor, even when both identities match.
func (s *Store) confirmDirectory(ctx context.Context) error {
	current, err := walkDirectory(ctx, s.path)
	if err != nil {
		return err
	}
	defer current.Close()
	var locked, found unix.Stat_t
	if unix.Fstat(int(s.root.Fd()), &locked) != nil || unix.Fstat(int(current.Fd()), &found) != nil ||
		!private(&locked) || !private(&found) || identify(&locked) != identify(&found) {
		return ErrUnsafe
	}
	return nil
}

func filename(digest [32]byte, partial bool) string {
	name := hex.EncodeToString(digest[:])
	if partial {
		return name + ".part"
	}
	return name
}

func (s *Store) scan(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		names, err := s.root.Readdirnames(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("scan objects: %w", err)
		}
		for _, name := range names {
			base, partial := strings.CutSuffix(name, ".part")
			var digest [32]byte
			if len(base) != 64 {
				return ErrUnsafe
			}
			if _, err := hex.Decode(digest[:], []byte(base)); err != nil || digest == ([32]byte{}) || name != filename(digest, partial) || s.objects[digest] != nil {
				return ErrUnsafe
			}
			st, err := s.fileInfo(name)
			if err != nil {
				return err
			}
			if len(s.objects) >= maxObjects || uint64(st.Size) > s.quota-s.used {
				return ErrQuota
			}
			s.objects[digest] = &object{file: identify(&st), partial: partial, charge: uint32(st.Size), exists: true}
			s.used += uint64(st.Size)
		}
		if errors.Is(err, io.EOF) {
			return ctx.Err()
		}
	}
}

func (s *Store) absent(digest [32]byte, partial bool) error {
	var st unix.Stat_t
	if err := unix.Fstatat(int(s.root.Fd()), filename(digest, partial), &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
		return ErrUnsafe
	}
	return nil
}

func safeFile(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0o7777 == 0o600 &&
		st.Nlink == 1 && st.Uid == uint32(os.Geteuid()) && st.Size >= 0 && st.Size <= MaxSize
}

func (s *Store) fileInfo(name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if unix.Fstatat(int(s.root.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !safeFile(&st) {
		return st, ErrUnsafe
	}
	return st, nil
}

// Never open a device, symlink or hard link as an object, or truncate by
// name. Check the original inode again after opening and before returning.
func (s *Store) openFile(digest [32]byte, obj *object, write bool) (*os.File, int, error) {
	name := filename(digest, obj.partial)
	flags := unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_NOCTTY
	if write {
		if !obj.partial {
			return nil, 0, ErrUnsafe
		}
		flags |= unix.O_RDWR
	} else {
		flags |= unix.O_RDONLY
	}
	if obj.exists {
		st, err := s.fileInfo(name)
		if err != nil || identify(&st) != obj.file {
			return nil, 0, ErrUnsafe
		}
	} else {
		if !write {
			return nil, 0, ErrUnsafe
		}
		flags |= unix.O_CREAT | unix.O_EXCL
	}
	fd, err := unix.Openat(int(s.root.Fd()), name, flags, 0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("open object: %w", err)
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !safeFile(&st) || (obj.exists && identify(&st) != obj.file) {
		unix.Close(fd)
		return nil, 0, ErrUnsafe
	}
	if !obj.exists {
		obj.file = identify(&st)
		obj.exists = true
	}
	return os.NewFile(uintptr(fd), "object"), int(st.Size), nil
}

func (s *Store) confirm(digest [32]byte, obj *object, size int) error {
	st, err := s.fileInfo(filename(digest, obj.partial))
	if err != nil || identify(&st) != obj.file {
		return ErrUnsafe
	}
	if st.Size != int64(size) {
		return ErrCorrupt
	}
	return nil
}

func (s *Store) readFile(digest [32]byte, obj *object, durable bool) ([]byte, error) {
	f, size, err := s.openFile(digest, obj, durable && obj.partial)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data := make([]byte, size)
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, fmt.Errorf("read object: %w", err)
	}
	// A prior process may have died after its final write but before Sync.
	// Reusing all valid chunks must still make the file durable before rename.
	if durable {
		if err := f.Sync(); err != nil {
			return nil, fmt.Errorf("sync complete object: %w", err)
		}
	}
	if err := s.confirm(digest, obj, size); err != nil {
		return nil, err
	}
	return data, nil
}

func (s *Store) stage(ctx context.Context, digest [32]byte, obj *object, size uint32, off int, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(ctx); err != nil {
		return err
	}
	return s.writePart(digest, obj, size, off, data)
}

// A crash may leave a hole or a torn chunk. Only the authenticated chunk
// hashes supplied on a subsequent Fetch determine which bytes can be reused.
func (s *Store) writePart(digest [32]byte, obj *object, size uint32, off int, data []byte) error {
	created := !obj.exists
	f, previous, err := s.openFile(digest, obj, true)
	if err != nil {
		return err
	}
	defer f.Close()
	if previous != int(size) {
		if err := f.Truncate(int64(size)); err != nil {
			return fmt.Errorf("size stage: %w", err)
		}
	}
	if len(data) > 0 {
		if _, err := f.WriteAt(data, int64(off)); err != nil {
			return fmt.Errorf("store chunk: %w", err)
		}
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync chunk: %w", err)
	}
	if err := s.confirm(digest, obj, int(size)); err != nil {
		return err
	}
	if created {
		return s.root.Sync()
	}
	return nil
}

func (s *Store) move(digest [32]byte, obj *object) error {
	from, to := filename(digest, obj.partial), filename(digest, !obj.partial)
	st, err := s.fileInfo(from)
	if err != nil || identify(&st) != obj.file {
		return ErrUnsafe
	}
	if err := renameExclusive(int(s.root.Fd()), from, to); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return ErrUnsafe
		}
		return fmt.Errorf("move object: %w", err)
	}
	obj.partial = !obj.partial
	if err := s.confirm(digest, obj, int(st.Size)); err != nil {
		return err
	}
	if err := s.root.Sync(); err != nil {
		return fmt.Errorf("sync object directory: %w", err)
	}
	return nil
}
