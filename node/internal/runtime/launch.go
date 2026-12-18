// Package runtime supervises a trusted, locally installed worker. Only the
// worker is native. An artifact from a peer may never supply the executable,
// its expected digest, arguments, working directory or environment.
package runtime

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

const maxBinaryBytes = 128 << 20

var ErrIsolation = errors.New("mandatory worker isolation unavailable")
var ErrExecutable = errors.New("untrusted worker executable")

type workerImage struct {
	binary  string
	pin     [32]byte
	scratch string
	// The package bin directory is separate from the locked profile. Pin
	// both identities and never create launch files in the signed bundle.
	installed      os.FileInfo
	bundledProfile os.FileInfo
	// A verified compiled program for this one launch, read by the worker
	// on descriptor 3. The store keeps its own handle open.
	compiled *os.File
	// What this one launch reserved. Zero means the least reservation.
	memory uint64
	// This launch compiles a program and may use more processor time.
	compiling bool
	// Optional. Receives the most memory any process of this launch used.
	peak *uint64
	// Optional. Every launch then starts the same checked copy of the worker
	// instead of a copy of its own.
	shared *stagedWorker
}

// stagedWorker is one runner's copy of the worker, kept in its scratch
// folder across launches and restarts. macOS examines every new executable
// file on its first start, one file at a time for the whole machine, so a
// copy for each launch cost each request about 0.3 s and let one busy Mac
// start only three workers a second. The copy is hashed again before every
// start, as a fresh one was.
type stagedWorker struct {
	mu   sync.Mutex
	dir  string
	info os.FileInfo
}

const stagedName = "worker-stage"

// adopt returns the kept copy if it still passes every check of a fresh one.
func (w workerImage) adopt(dir string) (os.FileInfo, bool) {
	f, err := os.OpenFile(filepath.Join(dir, "worker"), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	info, err := f.Stat()
	return info, err == nil && trusted(info, false) && w.stageMatches(dir, info, true)
}

// stage gives one launch a private folder with a checked copy of the worker
// and what to call when the launch is over.
func (w workerImage) stage(ctx context.Context) (string, os.FileInfo, func() error, error) {
	if w.shared == nil {
		return w.snapshotStage(ctx)
	}
	kept := func() error { return nil }
	s := w.shared
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir != "" && w.stageMatches(s.dir, s.info, false) {
		return s.dir, s.info, kept, nil
	}
	s.dir, s.info = "", nil
	root, err := filepath.EvalSymlinks(w.scratch)
	if err != nil {
		return "", nil, nil, ErrIsolation
	}
	dir := filepath.Join(root, stagedName)
	if info, ok := w.adopt(dir); ok {
		s.dir, s.info = dir, info
		return dir, info, kept, nil
	}
	// Missing or changed. Replace it with a fresh copy under the same name.
	fresh, _, remove, err := w.snapshotStage(ctx)
	if err != nil {
		return "", nil, nil, err
	}
	if os.RemoveAll(dir) != nil || os.Rename(fresh, dir) != nil {
		_ = remove()
		return "", nil, nil, ErrIsolation
	}
	info, ok := w.adopt(dir)
	if !ok {
		_ = os.RemoveAll(dir)
		return "", nil, nil, ErrIsolation
	}
	s.dir, s.info = dir, info
	return dir, info, kept, nil
}

type prepared struct {
	cmd     *exec.Cmd
	cleanup func() error
	usage   *processUsage
	verify  func() bool
}
type processUsage struct {
	PeakMemoryBytes, PeakRSSBytes, CPUUsec, OOMKills uint64
}

func trusted(info os.FileInfo, dir bool) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (st.Uid != uint32(os.Geteuid()) && st.Uid != 0) {
		return false
	}
	if dir {
		return info.Mode() == os.ModeDir|0700 && st.Uid == uint32(os.Geteuid())
	}
	return info.Mode().IsRegular() && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 &&
		info.Mode().Perm()&0022 == 0 && info.Mode().Perm()&0100 != 0 && info.Size() > 0 && info.Size() <= maxBinaryBytes
}

func (w workerImage) installationMatches() bool {
	source := filepath.Dir(w.binary)
	if w.bundledProfile != nil {
		profile, err := os.Lstat(w.scratch)
		if err != nil || !os.SameFile(profile, w.bundledProfile) || !privateDir(source) {
			return false
		}
	} else if source != w.scratch || !privateDir(filepath.Dir(w.scratch)) {
		return false
	}
	info, err := os.Lstat(source)
	return err == nil && trusted(info, true) && os.SameFile(info, w.installed)
}

func (w workerImage) sourceMode() os.FileMode {
	if w.bundledProfile != nil {
		return 0700
	}
	return 0500
}

func (w workerImage) open() (*os.File, error) {
	if !privateDir(w.scratch) {
		return nil, ErrIsolation
	}
	if w.installed == nil && w.bundledProfile == nil {
		f, err := os.OpenFile(w.binary, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
		if err != nil {
			return nil, ErrExecutable
		}
		return f, nil
	}
	if !w.installationMatches() {
		return nil, ErrIsolation
	}
	root, err := os.OpenRoot(filepath.Dir(w.binary))
	if err != nil {
		return nil, ErrIsolation
	}
	defer root.Close()
	info, err := root.Stat(".")
	if err != nil || !trusted(info, true) || !os.SameFile(info, w.installed) {
		return nil, ErrIsolation
	}
	return installedFile(root, filepath.Base(w.binary), w.sourceMode(), maxBinaryBytes)
}

// Keep the checked descriptor through hashing. A pathname lookup after
// copying could inspect a replacement instead of the inode just read.
func (w workerImage) snapshot(dst io.Writer, f *os.File, size int64) error {
	return w.copyPinned(dst, f, size, w.sourceMode())
}

func (w workerImage) copyPinned(dst io.Writer, f *os.File, size int64, mode os.FileMode) error {
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, hash), io.LimitReader(f, maxBinaryBytes+1))
	if err != nil || n != size || [32]byte(hash.Sum(nil)) != w.pin {
		return ErrExecutable
	}
	if w.installed != nil {
		info, err := f.Stat()
		if err != nil || !validInstalledFile(info, mode, maxBinaryBytes) || info.Size() != size || !privateFile(f) {
			return ErrExecutable
		}
	}
	return nil
}

// snapshotStage copies the pinned local image into a new private folder.
func (w workerImage) snapshotStage(ctx context.Context) (string, os.FileInfo, func() error, error) {
	f, err := w.open()
	if err != nil {
		return "", nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !trusted(info, false) || !privateFile(f) {
		return "", nil, nil, ErrExecutable
	}
	dir, err := os.MkdirTemp(w.scratch, "launch-")
	if err != nil {
		return "", nil, nil, ErrIsolation
	}
	path := filepath.Join(dir, "worker")
	remove := sync.OnceValue(func() error {
		drop := os.Remove(path)
		if os.IsNotExist(drop) {
			drop = nil
		}
		return errors.Join(drop, os.Remove(dir))
	})
	complete := false
	defer func() {
		if !complete {
			_ = remove()
		}
	}()
	if !privateDir(dir) {
		return "", nil, nil, ErrIsolation
	}
	dst, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0500)
	if err != nil {
		return "", nil, nil, ErrIsolation
	}
	if !privateFile(dst) {
		_ = dst.Close()
		return "", nil, nil, ErrIsolation
	}
	copyErr := w.snapshot(dst, f, info.Size())
	copied, statErr := dst.Stat()
	if dst.Close() != nil || copyErr != nil || statErr != nil || copied.Size() != info.Size() {
		return "", nil, nil, ErrExecutable
	}
	if err := ctx.Err(); err != nil {
		return "", nil, nil, err
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || !w.stageMatches(real, copied, false) {
		return "", nil, nil, ErrIsolation
	}
	complete = true
	return real, copied, remove, nil
}

// prepare snapshots the pinned local image before exec. The working directory
// contains no profile files. No descriptor other than standard pipes and an
// optional read-only compiled program is supplied.
func (w workerImage) prepare(ctx context.Context) (*prepared, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(w.binary) || !filepath.IsAbs(w.scratch) || w.pin == ([32]byte{}) {
		return nil, ErrExecutable
	}
	root, err := os.Lstat(w.scratch)
	if err != nil || !trusted(root, true) {
		return nil, ErrIsolation
	}
	real, copied, remove, err := w.stage(ctx)
	if err != nil {
		return nil, err
	}
	complete := false
	defer func() {
		if !complete {
			_ = remove()
		}
	}()
	// A kept copy that fails a check is never started. Forget it, so that
	// the next launch checks it in full and replaces it.
	forget := func() {
		if s := w.shared; s != nil {
			s.mu.Lock()
			if s.dir == real {
				s.dir, s.info = "", nil
			}
			s.mu.Unlock()
		}
	}
	verify := func() bool {
		if w.stageMatches(real, copied, true) {
			return true
		}
		forget()
		return false
	}
	mode := ""
	if w.compiling {
		mode = prepareFlag
	} else if w.compiled != nil {
		mode = compiledFlag
	}
	cmd, err := isolatedCommand(ctx, real, mode)
	if err != nil {
		forget()
		return nil, errors.Join(ErrIsolation, err)
	}
	if cmd == nil {
		forget()
		return nil, ErrIsolation
	}
	if w.compiled != nil {
		// Cleanup closes this copy. The store's handle stays open.
		fd, err := unix.FcntlInt(w.compiled.Fd(), unix.F_DUPFD_CLOEXEC, 3)
		if err != nil {
			return nil, ErrIsolation
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, os.NewFile(uintptr(fd), "compiled"))
	}
	closeDescriptors := sync.OnceValue(func() error {
		var result error
		for _, file := range cmd.ExtraFiles {
			if file != nil {
				result = errors.Join(result, file.Close())
			}
		}
		return result
	})
	if !validLauncherFiles(cmd, w.compiled != nil) {
		_ = closeDescriptors()
		return nil, ErrIsolation
	}
	cmd.Env = []string{}
	cmd.Stderr = nil
	usage := new(processUsage)
	finish, err := attachLimits(ctx, cmd, usage, w.memory)
	if err != nil || finish == nil {
		_ = closeDescriptors()
		return nil, ErrIsolation
	}
	cleanup := sync.OnceValue(func() error { return errors.Join(finish(), closeDescriptors(), remove()) })
	complete = true
	return &prepared{cmd: cmd, cleanup: cleanup, usage: usage, verify: verify}, nil
}
