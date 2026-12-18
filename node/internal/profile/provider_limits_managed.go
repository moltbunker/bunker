//go:build (darwin && arm64 && cgo) || linux

package profile

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/settings"
	"golang.org/x/sys/unix"
)

const ManagedLimitsSupported = true
const limitsFile = "node.toml"

var presets = map[string]settings.Limits{
	"paused":   {ShutdownMS: 5000},
	"local":    {MaxJobs: 1, MemoryBytes: 512 << 20, StorageBytes: 128 << 20, ShutdownMS: 5000},
	"standard": {MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 256 << 20, TrafficBytesPerSecond: 1 << 20, ShutdownMS: 5000},
	"expanded": {MaxJobs: 4, MemoryBytes: 2 << 30, StorageBytes: 512 << 20, TrafficBytesPerSecond: 1 << 20, ShutdownMS: 5000},
}

// PresetLimits returns the budget of one named preset.
func PresetLimits(preset string) (settings.Limits, bool) {
	l, ok := presets[preset]
	return l, ok
}

// Desktop owns only exact documents it generates. Even a comment added by
// an operator hands the file back to manual management.
func limitsDocument(preset string) []byte {
	l := presets[preset]
	return []byte(fmt.Sprintf(`# Bunker Desktop provider limits v1 (%s)
version = 1

[limits]
max_jobs = %d
memory_bytes = %d
storage_bytes = %d
traffic_bytes_per_second = %d
shutdown_ms = %d
`, preset, l.MaxJobs, l.MemoryBytes, l.StorageBytes, l.TrafficBytesPerSecond, l.ShutdownMS))
}

func revision(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func sameObject(a, b *unix.Stat_t) bool { return a.Ino == b.Ino && a.Dev == b.Dev }

func safeLimitsDir(dir string, fd int) bool {
	var opened, current unix.Stat_t
	return privatefs.RuntimeDir(dir) && unix.Fstat(fd, &opened) == nil &&
		unix.Lstat(dir, &current) == nil && sameObject(&opened, &current)
}

func readLimits(dir int, name string) (ProviderLimits, error) {
	var before, opened, after unix.Stat_t
	uid := uint32(os.Geteuid())
	if err := unix.Fstatat(dir, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return ProviderLimits{"unset", revision(nil)}, nil
		}
		return ProviderLimits{}, err
	}
	if !privateFile(&before, uid) || before.Mode&07777 != 0600 || before.Size > settings.MaxBytes {
		return ProviderLimits{}, ErrOperatorSettings
	}
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_NOCTTY, 0)
	if err != nil {
		return ProviderLimits{}, ErrUnsafe
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	matches := func(st *unix.Stat_t) bool {
		return sameObject(&before, st) && privateFile(st, uid) && st.Mode == before.Mode &&
			st.Size == before.Size && st.Mtim == before.Mtim && st.Ctim == before.Ctim
	}
	if unix.Fstat(fd, &opened) != nil || !matches(&opened) || !privatefs.Empty(file) {
		return ProviderLimits{}, ErrUnsafe
	}
	raw, err := io.ReadAll(io.LimitReader(file, settings.MaxBytes+1))
	if err != nil || int64(len(raw)) != before.Size || unix.Fstatat(dir, name, &after, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		!matches(&after) {
		return ProviderLimits{}, ErrUnsafe
	}
	for preset := range presets {
		if bytes.Equal(raw, limitsDocument(preset)) {
			return ProviderLimits{preset, revision(raw)}, nil
		}
	}
	return ProviderLimits{}, ErrOperatorSettings
}

// AllowsBundledPaper runs under the daemon's existing profile lock. The
// independently confirmed local paper boot can only narrow managed limits.
// With no limits file the original one-boot opt-in remains available.
func (p *Profile) AllowsBundledPaper() bool {
	if p == nil || p.locked == nil {
		return false
	}
	lock, err := p.locked.SyscallConn()
	if err != nil {
		return false
	}
	// Keep the lock alive through the check. A reopened path may resolve
	// to a different directory and an absent file can mimic a saved pause.
	allowed := false
	err = lock.Control(func(raw uintptr) {
		fd := int(raw)
		current, err := readLimits(fd, limitsFile)
		if err != nil || current.Revision != p.configRevision || !safeLimitsDir(p.Dir(), fd) {
			return
		}
		if current.Preset == "unset" {
			allowed = p.Settings() == settings.Defaults()
			return
		}
		l := presets[current.Preset]
		allowed = l.MaxJobs > 0 && p.Settings().Limits == l
	})
	return err == nil && allowed
}

// ManagedLimits requires the same nonblocking exclusive directory lock as
// the daemon. A read before initial setup must leave the filesystem alone.
func ManagedLimits(ctx context.Context, path, preset, expect string) (ProviderLimits, error) {
	if err := ctx.Err(); err != nil {
		return ProviderLimits{}, err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return ProviderLimits{}, ErrLimitsArgs
	}
	write := preset != "" || expect != ""
	if write {
		_, valid := presets[preset]
		var digest [32]byte
		if !valid || len(expect) != 64 {
			return ProviderLimits{}, ErrLimitsArgs
		}
		if _, err := hex.Decode(digest[:], []byte(expect)); err != nil || hex.EncodeToString(digest[:]) != expect {
			return ProviderLimits{}, ErrLimitsArgs
		}
	}
	dir, fd, err := openDirectory(path, write && expect == revision(nil))
	if errors.Is(err, unix.ENOENT) {
		if write {
			return ProviderLimits{}, ErrLimitsConflict
		}
		return ProviderLimits{"unset", revision(nil)}, nil
	}
	if err != nil {
		return ProviderLimits{}, err
	}
	defer unix.Close(fd)
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return ProviderLimits{}, ErrLocked
		}
		return ProviderLimits{}, err
	}
	if !safeLimitsDir(dir, fd) {
		return ProviderLimits{}, ErrUnsafe
	}
	current, err := readLimits(fd, limitsFile)
	if err != nil || !write {
		return current, err
	}
	if current.Revision != expect {
		return ProviderLimits{}, ErrLimitsConflict
	}
	if current.Preset == preset {
		return current, nil
	}
	return saveLimits(ctx, dir, fd, current, preset)
}

func saveLimits(ctx context.Context, dir string, fd int, current ProviderLimits, preset string) (ProviderLimits, error) {
	temp := ".provider-limits-" + rand.Text()
	stage, err := unix.Openat(fd, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ProviderLimits{}, err
	}
	f := os.NewFile(uintptr(stage), temp)
	defer f.Close()
	var staged unix.Stat_t
	if unix.Fstat(stage, &staged) != nil {
		return ProviderLimits{}, ErrUnsafe
	}
	// Only clean up the staging inode created here. An intervening editor
	// can never cause a displaced file to be discarded on a failed swap.
	defer func() {
		var st unix.Stat_t
		if unix.Fstatat(fd, temp, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && sameObject(&staged, &st) {
			_ = unix.Unlinkat(fd, temp, 0)
		}
	}()
	raw := limitsDocument(preset)
	expected := ProviderLimits{preset, revision(raw)}
	if !privatefs.Empty(f) {
		return ProviderLimits{}, ErrUnsafe
	}
	if _, err := f.Write(raw); err != nil {
		return ProviderLimits{}, err
	}
	if err := f.Sync(); err != nil {
		return ProviderLimits{}, err
	}
	if check, err := readLimits(fd, temp); err != nil || check != expected || !safeLimitsDir(dir, fd) {
		return ProviderLimits{}, ErrUnsafe
	}
	if check, err := readLimits(fd, limitsFile); err != nil || check != current {
		return ProviderLimits{}, ErrLimitsConflict
	}
	if err := ctx.Err(); err != nil {
		return ProviderLimits{}, err
	}
	// Never unconditionally replace an operator file. For updates retain
	// the displaced bytes until their original revision is authenticated.
	rename, swapped := privatefs.RenameNew, current.Preset != "unset"
	if swapped {
		rename = privatefs.RenameSwap
	}
	if err := rename(fd, temp, limitsFile); err != nil {
		if errors.Is(err, unix.EEXIST) || errors.Is(err, unix.ENOENT) {
			return ProviderLimits{}, ErrLimitsConflict
		}
		return ProviderLimits{}, err
	}
	if swapped {
		if old, err := readLimits(fd, temp); err != nil || old != current {
			var live unix.Stat_t
			if unix.Fstatat(fd, limitsFile, &live, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameObject(&staged, &live) ||
				privatefs.RenameSwap(fd, temp, limitsFile) != nil || unix.Fsync(fd) != nil {
				return ProviderLimits{}, ErrUnsafe
			}
			return ProviderLimits{}, ErrLimitsConflict
		}
		if err := unix.Unlinkat(fd, temp, 0); err != nil {
			return ProviderLimits{}, err
		}
	}
	if err := unix.Fsync(fd); err != nil {
		return ProviderLimits{}, err
	}
	if saved, err := readLimits(fd, limitsFile); err != nil || saved != expected || !safeLimitsDir(dir, fd) {
		return ProviderLimits{}, ErrUnsafe
	}
	return expected, nil
}
