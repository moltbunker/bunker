package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/rpc"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
)

// A compiled form is a local cache of interpreter bytecode. This machine's
// own isolated worker writes it once and later workers map it instead of
// compiling again. It is named after the program, the worker build and its
// own SHA-256. It is never accepted from, or sent to, another node.
const (
	maxCompiledBytes = 256 << 20
	compiledSuffix   = ".compiled"
	compiledKept     = 4
	// Launcher modes. A worker gets a stored form, or compiles one.
	compiledFlag      = "compiled"
	prepareFlag       = "prepare"
	prepareCPUSeconds = 300
)

// The worker refuses a program with more code than this.
const maxCodeBytes = 48 << 20

// prepareMemory is the reservation for one compile. Measured peaks were
// about 32 times the size of the code.
func prepareMemory(program int) uint64 {
	return 256<<20 + 32*min(uint64(program), maxCodeBytes)
}

// compiledLimit bounds the stored form of one program, so that a small
// program reserves little disk for its compile. Measured forms were about
// five times the size of the code.
func compiledLimit(program int) uint64 {
	return min(maxCompiledBytes, 32<<20+5*uint64(program))
}

// HostNeed is the most memory and disk that one program takes from a
// scheduler at a time: the larger of its one compile and one request under
// this grant. A caller adds what it holds itself.
func HostNeed(program int, memory uint64) (uint64, uint64) {
	return max(prepareMemory(program), memory+workerOverhead+compiledLimit(program), workerReservation),
		maxBinaryBytes + compiledLimit(program)
}

// Compiling happens once, so it may take far longer than a request. Its
// time depends on the instructions more than on the size.
func prepareAllowance(program int) time.Duration {
	return 30*time.Second + time.Duration(program>>20)*2*time.Second
}

// StartAllowance is the extra time a host may need before a program first
// answers there: one compile, and a transfer at a provider's traffic limit.
// A program of up to 2 MiB starts within the usual limits and gets none.
func StartAllowance(program int) time.Duration {
	if program <= 2<<20 {
		return 0
	}
	return prepareAllowance(program) + time.Duration(program>>20)*2*time.Second
}

type compiledStore struct {
	dir string
	pin [32]byte

	mu    sync.Mutex
	ready map[policy.Digest]*compiledForm
	busy  map[policy.Digest]*building
}

type compiledForm struct {
	file *os.File
	path string
	info os.FileInfo
}

// current is the check before each use. The content was hashed when this
// process opened the file, so only a later change has to be noticed.
func (f *compiledForm) current() bool {
	now, err := f.file.Stat()
	if err != nil {
		return false
	}
	disk, err := os.Lstat(f.path)
	return err == nil && os.SameFile(disk, f.info) && now.Size() == f.info.Size() &&
		now.ModTime().Equal(f.info.ModTime()) && now.Mode() == f.info.Mode()
}

func (s *compiledStore) prefix(program policy.Digest) string {
	return hex.EncodeToString(program[:]) + "-" + hex.EncodeToString(s.pin[:8]) + "-"
}

// form returns the stored compiled form of program and has build write it
// when none is usable. One build runs for all callers. It keeps going when
// the caller that started it gives up, so the next request finds the result.
func (s *compiledStore) form(ctx context.Context, program policy.Digest, build func(io.Writer) ([32]byte, error)) (*compiledForm, error) {
	s.mu.Lock()
	if s.busy == nil {
		s.busy, s.ready = map[policy.Digest]*building{}, map[policy.Digest]*compiledForm{}
		s.sweep()
	}
	if f := s.ready[program]; f != nil {
		if f.current() {
			s.mu.Unlock()
			return f, nil
		}
		delete(s.ready, program)
	}
	b := s.busy[program]
	if b == nil {
		b = &building{done: make(chan struct{})}
		s.busy[program] = b
		go s.fill(program, b, build)
	}
	s.mu.Unlock()
	select {
	case <-b.done:
		return b.form, b.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// building is one build in progress. form and err are set before done closes.
type building struct {
	done chan struct{}
	form *compiledForm
	err  error
}

func (s *compiledStore) fill(program policy.Digest, b *building, build func(io.Writer) ([32]byte, error)) {
	f, err := s.open(program)
	if f == nil && err == nil {
		if err = s.write(program, build); err == nil {
			if f, err = s.open(program); f == nil && err == nil {
				err = ErrIsolation
			}
		}
	}
	s.mu.Lock()
	delete(s.busy, program)
	if f != nil {
		s.ready[program] = f
		s.prune(f.path)
	}
	b.form, b.err = f, err
	s.mu.Unlock()
	close(b.done)
}

// sweep removes unfinished files from an earlier run. The caller holds the
// lock and no build of this store has started yet.
func (s *compiledStore) sweep() {
	entries, _ := os.ReadDir(s.dir)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), compiledSuffix) {
			_ = os.Remove(filepath.Join(s.dir, entry.Name()))
		}
	}
}

// drop forgets a form the worker refused, so the next request builds again.
func (s *compiledStore) drop(program policy.Digest, f *compiledForm) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready[program] == f {
		delete(s.ready, program)
	}
	// A rebuild may be about to reopen a file with this same name.
	if s.busy[program] == nil {
		_ = os.Remove(f.path)
	}
}

// open verifies what is on disk. A file whose content no longer matches its
// name is refused and removed.
func (s *compiledStore) open(program policy.Digest) (*compiledForm, error) {
	if err := os.Mkdir(s.dir, 0700); err != nil && !os.IsExist(err) {
		return nil, ErrIsolation
	}
	if info, err := os.Lstat(s.dir); err != nil || !trusted(info, true) || !privateDir(s.dir) {
		return nil, ErrIsolation
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, ErrIsolation
	}
	prefix := s.prefix(program)
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(s.dir, name)
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, compiledSuffix) {
			continue
		}
		if f := verifyCompiled(path, name[len(prefix):len(name)-len(compiledSuffix)]); f != nil {
			return f, nil
		}
		_ = os.Remove(path)
	}
	return nil, nil
}

func verifyCompiled(path, digest string) *compiledForm {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil
	}
	info, err := file.Stat()
	hash := sha256.New()
	valid := err == nil && info.Mode() == 0400 && info.Size() > 0 && info.Size() <= maxCompiledBytes && privateFile(file)
	if valid {
		n, err := io.Copy(hash, io.LimitReader(file, maxCompiledBytes+1))
		valid = err == nil && n == info.Size() && hex.EncodeToString(hash.Sum(nil)) == digest
	}
	f := &compiledForm{file: file, path: path, info: info}
	if !valid || !f.current() {
		_ = file.Close()
		return nil
	}
	return f
}

func (s *compiledStore) write(program policy.Digest, build func(io.Writer) ([32]byte, error)) error {
	tmp, err := os.CreateTemp(s.dir, "new-")
	if err != nil {
		return ErrIsolation
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	sum, err := build(tmp)
	if err != nil {
		return err
	}
	final := filepath.Join(s.dir, s.prefix(program)+hex.EncodeToString(sum[:])+compiledSuffix)
	if tmp.Chmod(0400) != nil || tmp.Sync() != nil || os.Rename(tmp.Name(), final) != nil {
		return ErrIsolation
	}
	return nil
}

// A profile runs one release at a time. Keep a few recent forms for a
// rollback and remove the rest, but never the file of a build that is still
// running. The caller holds the lock.
func (s *compiledStore) prune(keep string) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	type aged struct {
		path string
		at   time.Time
	}
	var old []aged
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(s.dir, name)
		building := false
		for program := range s.busy {
			building = building || strings.HasPrefix(name, hex.EncodeToString(program[:]))
		}
		if info, err := entry.Info(); err == nil && path != keep && !building && strings.HasSuffix(name, compiledSuffix) {
			old = append(old, aged{path, info.ModTime()})
		}
	}
	slices.SortFunc(old, func(a, b aged) int { return b.at.Compare(a.at) })
	for i := compiledKept - 1; i < len(old); i++ {
		_ = os.Remove(old[i].path)
		// Let go of the open file too, or its disk space stays in use.
		for program, f := range s.ready {
			if f.path == old[i].path {
				delete(s.ready, program)
			}
		}
	}
}

// stored returns the compiled form of an accepted program. Nil means this
// supervisor has no store and the worker compiles on every request.
func (s *supervisor) stored(ctx context.Context, capacity *scheduler.Scheduler, grant invocationGrant, program []byte) (*compiledForm, error) {
	if s.compiled == nil {
		return nil, nil
	}
	return s.compiled.form(ctx, grant.Component, func(sink io.Writer) ([32]byte, error) {
		return s.compile(ctx, capacity, grant, program, sink)
	})
}

// compile runs the pinned worker once with the program and no event. A
// failed compile counts against the program like a failed request.
func (s *supervisor) compile(parent context.Context, capacity *scheduler.Scheduler, grant invocationGrant, program []byte, sink io.Writer) (sum [32]byte, err error) {
	// The build outlives the request that started it. Keep only its values.
	ctx, cancel := context.WithTimeoutCause(context.WithoutCancel(parent), prepareAllowance(len(program)), ErrWatchdog)
	defer cancel()
	slot, err := capacity.Reserve(ctx, scheduler.Job{
		ID: "prepare-" + hex.EncodeToString(grant.Component[:8]), MemoryBytes: prepareMemory(len(program)), StorageBytes: maxBinaryBytes + compiledLimit(len(program)),
	})
	if err != nil {
		return sum, err
	}
	defer slot.Release()
	key := workloadKey{grant.Workload, grant.Component}
	if err := s.history.begin(key); err != nil {
		return sum, err
	}
	refusal := wire.Failure_FAILURE_UNSPECIFIED
	defer func() {
		status := healthy
		if refusal != wire.Failure_FAILURE_UNSPECIFIED {
			status = classify(&wire.Result{Outcome: &wire.Result_Failure{Failure: refusal}}, nil)
		} else if err != nil {
			status = classify(nil, err)
		}
		s.history.finish(key, status)
	}()
	keep := &sinkWriter{to: sink}
	image := s.image
	image.memory, image.compiling = prepareMemory(len(program)), true
	digest, err := guardedExchange(ctx, capacity, image, func(input io.WriteCloser, output io.Reader) (*[32]byte, error) {
		var challenge [40]byte
		rand.Read(challenge[:])
		generation := max(binary.BigEndian.Uint64(challenge[:8]), 1)
		if err := greet(input, output, generation, challenge[8:]); err != nil {
			return nil, err
		}
		order := &wire.Frame{Major: rpc.Major, Generation: generation, Body: &wire.Frame_Prepare{Prepare: &wire.Prepare{
			ComponentSha256: grant.Component[:], ComponentBytes: uint64(len(program)),
		}}}
		if rpc.WriteFrame(input, order) != nil {
			return nil, ErrProtocol
		}
		if n, err := input.Write(program); err != nil || n != len(program) || input.Close() != nil {
			return nil, ErrWorker
		}
		frame, err := rpc.ReadFrame(output, generation)
		answer := frame.GetPrepared()
		if err != nil || answer == nil {
			return nil, ErrProtocol
		}
		if answer.Failure != wire.Failure_FAILURE_UNSPECIFIED {
			refusal = answer.Failure
			return nil, fmt.Errorf("%w (%s)", ErrWorker, answer.Failure)
		}
		if len(answer.Sha256) != sha256.Size || answer.Bytes == 0 || answer.Bytes > compiledLimit(len(program)) {
			return nil, ErrProtocol
		}
		hash := sha256.New()
		n, err := io.Copy(io.MultiWriter(hash, keep), io.LimitReader(output, int64(answer.Bytes)))
		if keep.failed {
			return nil, ErrIsolation
		}
		var extra [1]byte
		if tail, end := io.ReadFull(output, extra[:]); err != nil || uint64(n) != answer.Bytes || tail != 0 || end != io.EOF ||
			!bytes.Equal(hash.Sum(nil), answer.Sha256) {
			return nil, ErrProtocol
		}
		return (*[32]byte)(answer.Sha256), nil
	})
	if err != nil {
		return sum, err
	}
	return *digest, nil
}

// sinkWriter tells a failing local disk apart from a misbehaving worker.
type sinkWriter struct {
	to     io.Writer
	failed bool
}

func (w *sinkWriter) Write(p []byte) (int, error) {
	n, err := w.to.Write(p)
	w.failed = w.failed || err != nil
	return n, err
}
