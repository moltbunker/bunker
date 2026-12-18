//go:build darwin && cgo

package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"bunker.local/node/internal/policy"
)

// These tests stand in for the isolated worker with a function that writes
// fixed bytes. They cover only what the daemon keeps on its own disk.

func testStore(t *testing.T) *compiledStore {
	t.Helper()
	return &compiledStore{dir: filepath.Join(scratch(t), "compiled"), pin: sha256.Sum256([]byte("worker build"))}
}

// writes counts each call, so a test can tell a compile from a reuse.
func writes(calls *atomic.Int32, form []byte) func(io.Writer) ([32]byte, error) {
	return func(sink io.Writer) ([32]byte, error) {
		calls.Add(1)
		_, err := sink.Write(form)
		return sha256.Sum256(form), err
	}
}

// onlyForm checks that the folder holds exactly one stored form, named after
// the program, the worker build and its own content.
func onlyForm(t *testing.T, s *compiledStore, program policy.Digest, form []byte) os.FileInfo {
	t.Helper()
	entries, err := os.ReadDir(s.dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("want one stored form, got %d entries, %v", len(entries), err)
	}
	path := filepath.Join(s.dir, entries[0].Name())
	data, err := os.ReadFile(path)
	sum := sha256.Sum256(data)
	if err != nil || !bytes.Equal(data, form) || entries[0].Name() != s.prefix(program)+hex.EncodeToString(sum[:])+compiledSuffix {
		t.Fatalf("stored %q does not hold the expected form", entries[0].Name())
	}
	info, err := os.Lstat(path)
	dir, derr := os.Lstat(s.dir)
	if err != nil || derr != nil || info.Mode() != 0400 || dir.Mode() != os.ModeDir|0700 {
		t.Fatal("stored form is not private and read-only")
	}
	return info
}

func TestCompiledStoreBuildsOnceAndReopens(t *testing.T) {
	s, ctx := testStore(t), t.Context()
	program, form := policy.Digest(sha256.Sum256([]byte("program"))), []byte("compiled program")
	var calls atomic.Int32
	first, err := s.form(ctx, program, writes(&calls, form))
	if err != nil || calls.Load() != 1 {
		t.Fatal("first request did not compile once", err)
	}
	stored := onlyForm(t, s, program, form)
	again, err := s.form(ctx, program, writes(&calls, form))
	if err != nil || again != first || calls.Load() != 1 {
		t.Fatal("second request compiled again", err)
	}
	// A new process on the same profile folder maps the same file.
	restarted := &compiledStore{dir: s.dir, pin: s.pin}
	reopened, err := restarted.form(ctx, program, writes(&calls, form))
	if err != nil || calls.Load() != 1 || !os.SameFile(reopened.info, stored) || !reopened.info.ModTime().Equal(stored.ModTime()) {
		t.Fatal("restart compiled again", err)
	}
	// Another worker build never maps this build's form.
	other := &compiledStore{dir: s.dir, pin: sha256.Sum256([]byte("other worker build"))}
	if f, err := other.form(ctx, program, writes(&calls, form)); err != nil || calls.Load() != 2 || os.SameFile(f.info, stored) {
		t.Fatal("another worker build reused this build's form", err)
	}
}

func TestCompiledStoreRefusesChangedForm(t *testing.T) {
	program, form := policy.Digest(sha256.Sum256([]byte("program"))), bytes.Repeat([]byte("compiled "), 512)
	writable := func(t *testing.T, path string, change func()) {
		t.Helper()
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		change()
		if err := os.Chmod(path, 0400); err != nil {
			t.Fatal(err)
		}
	}
	for name, change := range map[string]func(t *testing.T, path string){
		"edited in place": func(t *testing.T, path string) {
			writable(t, path, func() {
				f, err := os.OpenFile(path, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if _, err := f.WriteAt([]byte("X"), 100); err != nil {
					t.Fatal(err)
				}
			})
		},
		"replaced": func(t *testing.T, path string) {
			other := filepath.Join(filepath.Dir(path), "other")
			if os.WriteFile(other, bytes.Repeat([]byte("replaced "), 512), 0400) != nil || os.Rename(other, path) != nil {
				t.Fatal("replace")
			}
		},
		"truncated": func(t *testing.T, path string) {
			writable(t, path, func() {
				if err := os.Truncate(path, int64(len(form)/2)); err != nil {
					t.Fatal(err)
				}
			})
		},
		"wrong mode": func(t *testing.T, path string) {
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
		},
		"wrong name digest": func(t *testing.T, path string) {
			sum := sha256.Sum256([]byte("something else"))
			prefix := path[:strings.LastIndexByte(path, '-')+1]
			renamed := prefix + hex.EncodeToString(sum[:]) + compiledSuffix
			if err := os.Rename(path, renamed); err != nil {
				t.Fatal(err)
			}
		},
		"symbolic link": func(t *testing.T, path string) {
			outside := filepath.Join(t.TempDir(), "copy")
			if os.WriteFile(outside, form, 0400) != nil || os.Remove(path) != nil || os.Symlink(outside, path) != nil {
				t.Fatal("link")
			}
		},
	} {
		// The running store notices the change before the next use. A
		// restarted store hashes what it finds.
		for _, restart := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "", true: " before restart"}[restart], func(t *testing.T) {
				s, ctx := testStore(t), t.Context()
				var calls atomic.Int32
				if _, err := s.form(ctx, program, writes(&calls, form)); err != nil {
					t.Fatal(err)
				}
				before := onlyForm(t, s, program, form)
				change(t, filepath.Join(s.dir, before.Name()))
				if restart {
					s = &compiledStore{dir: s.dir, pin: s.pin}
				}
				f, err := s.form(ctx, program, writes(&calls, form))
				if err != nil || calls.Load() != 2 {
					t.Fatalf("changed form not rebuilt: %v, %d compiles", err, calls.Load())
				}
				if rebuilt := onlyForm(t, s, program, form); os.SameFile(rebuilt, before) || !os.SameFile(rebuilt, f.info) {
					t.Fatal("changed form still in use")
				}
			})
		}
	}
	// Content changed with its time restored is found by the hash on the
	// next start.
	t.Run("edited in place with time kept before restart", func(t *testing.T) {
		s, ctx := testStore(t), t.Context()
		var calls atomic.Int32
		if _, err := s.form(ctx, program, writes(&calls, form)); err != nil {
			t.Fatal(err)
		}
		before := onlyForm(t, s, program, form)
		path := filepath.Join(s.dir, before.Name())
		writable(t, path, func() {
			if os.WriteFile(path, bytes.Repeat([]byte("COMPILED "), 512), 0) != nil || os.Chtimes(path, before.ModTime(), before.ModTime()) != nil {
				t.Fatal("edit")
			}
		})
		s = &compiledStore{dir: s.dir, pin: s.pin}
		if _, err := s.form(ctx, program, writes(&calls, form)); err != nil || calls.Load() != 2 {
			t.Fatal("hash did not catch a same-size edit", err)
		}
		onlyForm(t, s, program, form)
	})
}

func TestCompiledStoreConcurrentFirstRequests(t *testing.T) {
	s, ctx := testStore(t), t.Context()
	program, form := policy.Digest(sha256.Sum256([]byte("program"))), []byte("compiled program")
	var calls atomic.Int32
	entered, gate := make(chan struct{}), make(chan struct{})
	slow := func(sink io.Writer) ([32]byte, error) {
		close(entered)
		<-gate
		return writes(&calls, form)(sink)
	}
	var wg sync.WaitGroup
	forms := make([]*compiledForm, 16)
	errs := make([]error, 16)
	wg.Add(1)
	go func() { defer wg.Done(); forms[0], errs[0] = s.form(ctx, program, slow) }()
	<-entered
	for i := 1; i < len(forms); i++ {
		wg.Add(1)
		go func() { defer wg.Done(); forms[i], errs[i] = s.form(ctx, program, writes(&calls, form)) }()
	}
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	for i := range forms {
		if errs[i] != nil || forms[i] != forms[0] {
			t.Fatal("concurrent requests got different forms", errs[i])
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("compiled %d times", calls.Load())
	}
	onlyForm(t, s, program, form)
}

func TestCompiledStoreKeepsNoFailedCompile(t *testing.T) {
	s, ctx := testStore(t), t.Context()
	program, form := policy.Digest(sha256.Sum256([]byte("program"))), []byte("compiled program")
	refused := errors.New("refused")
	var calls atomic.Int32
	entered, gate := make(chan struct{}), make(chan struct{})
	failing := func(sink io.Writer) ([32]byte, error) {
		calls.Add(1)
		close(entered)
		<-gate
		_, _ = sink.Write([]byte("partial"))
		return [32]byte{}, refused
	}
	errs := make(chan error, 4)
	go func() { _, err := s.form(ctx, program, failing); errs <- err }()
	<-entered
	// Requests already waiting share the one failure instead of each
	// compiling again.
	for range 3 {
		go func() { _, err := s.form(ctx, program, writes(&calls, form)); errs <- err }()
	}
	time.Sleep(50 * time.Millisecond)
	close(gate)
	for range 4 {
		if err := <-errs; !errors.Is(err, refused) {
			t.Fatal("waiter did not get the failure", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("one failure led to %d compiles", calls.Load())
	}
	// The next request compiles again.
	if _, err := s.form(ctx, program, writes(&calls, form)); err != nil || calls.Load() != 2 {
		t.Fatal("no compile after the failure", err, calls.Load())
	}
	onlyForm(t, s, program, form)

	// A failed compile leaves no file of any kind.
	empty := testStore(t)
	if _, err := empty.form(ctx, program, func(sink io.Writer) ([32]byte, error) {
		_, _ = sink.Write([]byte("partial"))
		return sha256.Sum256([]byte("partial")), refused
	}); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(empty.dir); err != nil || len(entries) != 0 {
		t.Fatal("failed compile left files", len(entries), err)
	}
}

func TestCompiledStoreWaiterStopsWithItsCaller(t *testing.T) {
	s := testStore(t)
	program, form := policy.Digest(sha256.Sum256([]byte("program"))), []byte("compiled program")
	var calls atomic.Int32
	gate := make(chan struct{})
	slow := func(sink io.Writer) ([32]byte, error) {
		<-gate
		return writes(&calls, form)(sink)
	}
	// The caller that starts a build leaves at its own deadline.
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if f, err := s.form(ctx, program, slow); f != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatal("caller kept waiting for the build it started", err)
	}
	// So does a caller waiting for that build.
	ctx, cancel = context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	start = time.Now()
	if f, err := s.form(ctx, program, writes(&calls, form)); f != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatal("waiter kept waiting after its caller left", err)
	}
	// The build goes on without them and the next request gets its result.
	close(gate)
	if _, err := s.form(t.Context(), program, writes(&calls, form)); err != nil || calls.Load() != 1 {
		t.Fatal("finished compile not reused", err, calls.Load())
	}
	onlyForm(t, s, program, form)
}

// Different programs on a fresh store build side by side. Clearing the
// unfinished files of an earlier run never removes a build in progress.
func TestCompiledStoreProgramsStartTogether(t *testing.T) {
	for range 50 {
		s := testStore(t)
		if os.Mkdir(s.dir, 0700) != nil || os.WriteFile(filepath.Join(s.dir, "new-123"), []byte("unfinished"), 0600) != nil {
			t.Fatal("leftover")
		}
		var calls atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, 2)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, errs[i] = s.form(t.Context(), sha256.Sum256([]byte{byte(i)}), func(sink io.Writer) ([32]byte, error) {
					calls.Add(1)
					form := bytes.Repeat([]byte{byte(i)}, 4096)
					_, err := sink.Write(form[:2048])
					time.Sleep(time.Millisecond)
					_, err2 := sink.Write(form[2048:])
					return sha256.Sum256(form), errors.Join(err, err2)
				})
			}()
		}
		close(start)
		wg.Wait()
		entries, err := os.ReadDir(s.dir)
		if errors.Join(errs...) != nil || calls.Load() != 2 || err != nil || len(entries) != 2 {
			t.Fatal("programs started together did not both build once", errs, calls.Load(), len(entries))
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), compiledSuffix) {
				t.Fatal("unfinished file kept", entry.Name())
			}
		}
	}
}

// More programs than the store keeps build at the same moment. Pruning for
// one of them never takes away a form another is still building or about to
// hand out, and each caller gets its own program's form.
func TestCompiledStoreManyProgramsStartTogether(t *testing.T) {
	const programs = 2 * compiledKept
	for range 50 {
		s := testStore(t)
		var calls atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make([]error, programs)
		for i := range programs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				want := bytes.Repeat([]byte{byte(i)}, 64)
				f, err := s.form(t.Context(), sha256.Sum256([]byte{byte(i)}), func(sink io.Writer) ([32]byte, error) {
					calls.Add(1)
					time.Sleep(2 * time.Millisecond)
					_, err := sink.Write(want)
					return sha256.Sum256(want), err
				})
				if err == nil {
					got := make([]byte, len(want)+1)
					n, _ := f.file.ReadAt(got, 0)
					if !bytes.Equal(got[:n], want) {
						err = errors.New("another program's form")
					}
				}
				errs[i] = err
			}()
		}
		close(start)
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Fatal("a request failed while others were pruned:", err)
		}
		// Each program has one caller here, so one build each.
		if calls.Load() != programs {
			t.Fatalf("%d programs built %d times", programs, calls.Load())
		}
		entries, err := os.ReadDir(s.dir)
		if err != nil || len(entries) != compiledKept {
			t.Fatalf("kept %d files, want %d", len(entries), compiledKept)
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), compiledSuffix) {
				t.Fatal("unfinished file kept", entry.Name())
			}
		}
	}
}

// openDescriptors counts this process's open descriptors.
func openDescriptors() int {
	n := 0
	for fd := range 4096 {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
			n++
		}
	}
	return n
}

// Pruned forms let go of their open files, so their disk space is freed
// and the descriptors held stay bounded by the forms kept.
func TestCompiledStorePruneLetsGoOfFiles(t *testing.T) {
	s, ctx := testStore(t), t.Context()
	settled := func() int {
		for range 3 {
			goruntime.GC()
			time.Sleep(10 * time.Millisecond)
		}
		return openDescriptors()
	}
	var calls atomic.Int32
	before := settled()
	for i := range 20 {
		if _, err := s.form(ctx, sha256.Sum256([]byte{byte(i)}), writes(&calls, []byte{'f', byte(i)})); err != nil {
			t.Fatal(err)
		}
	}
	after := settled()
	// The store itself must stay reachable, or the collector frees it all.
	goruntime.KeepAlive(s)
	t.Logf("%d descriptors before 20 programs, %d after", before, after)
	if after-before > compiledKept {
		t.Fatal("pruned forms still hold their files")
	}
}

func TestCompiledStoreFolderMustBePrivate(t *testing.T) {
	program, form := policy.Digest(sha256.Sum256([]byte("program"))), []byte("compiled program")
	var calls atomic.Int32
	for name, setup := range map[string]func(t *testing.T, dir string){
		"shared":  func(t *testing.T, dir string) { _ = os.Mkdir(dir, 0700); _ = os.Chmod(dir, 0755) },
		"symlink": func(t *testing.T, dir string) { _ = os.Symlink(t.TempDir(), dir) },
		"file":    func(t *testing.T, dir string) { _ = os.WriteFile(dir, nil, 0600) },
	} {
		t.Run(name, func(t *testing.T) {
			s := testStore(t)
			setup(t, s.dir)
			if f, err := s.form(t.Context(), program, writes(&calls, form)); f != nil || !errors.Is(err, ErrIsolation) || calls.Load() != 0 {
				t.Fatal("used a folder others can reach", err)
			}
		})
	}
}

func TestCompiledStoreSweepsAndPrunes(t *testing.T) {
	s, ctx := testStore(t), t.Context()
	if err := os.Mkdir(s.dir, 0700); err != nil {
		t.Fatal(err)
	}
	leftover := filepath.Join(s.dir, "new-123")
	if err := os.WriteFile(leftover, []byte("unfinished"), 0600); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	digests := make([]policy.Digest, 6)
	for i := range digests {
		digests[i] = sha256.Sum256([]byte{byte(i)})
		if _, err := s.form(ctx, digests[i], writes(&calls, []byte{'f', byte(i)})); err != nil {
			t.Fatal(err)
		}
		// Distinct times, so the newest forms are the ones kept.
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
		t.Fatal("unfinished file from an earlier run kept")
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil || len(entries) != compiledKept {
		t.Fatalf("kept %d forms", len(entries))
	}
	for _, d := range digests[len(digests)-compiledKept:] {
		if matches, _ := filepath.Glob(filepath.Join(s.dir, s.prefix(d)+"*")); len(matches) != 1 {
			t.Fatal("recent form pruned")
		}
	}
	// A pruned form is compiled again when its program returns.
	if _, err := s.form(ctx, digests[0], writes(&calls, []byte{'f', 0})); err != nil || calls.Load() != 7 {
		t.Fatal("pruned form not rebuilt", err)
	}
	// A form the worker refused is dropped and compiled again.
	f, err := s.form(ctx, digests[0], writes(&calls, []byte{'f', 0}))
	if err != nil {
		t.Fatal(err)
	}
	s.drop(digests[0], f)
	if _, err := os.Lstat(f.path); !os.IsNotExist(err) {
		t.Fatal("refused form kept on disk")
	}
	if _, err := s.form(ctx, digests[0], writes(&calls, []byte{'f', 0})); err != nil || calls.Load() != 8 {
		t.Fatal("refused form not rebuilt", err)
	}
}
