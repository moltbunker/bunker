package artifacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

type sample struct {
	data   []byte
	size   uint32
	digest [32]byte
	pins   [][32]byte
}

func fixture(n int) sample {
	p := sample{data: make([]byte, n), size: uint32(n)}
	for i := range p.data {
		p.data[i] = byte(i*13 + i/ChunkSize + 1)
	}
	p.digest = sha256.Sum256(p.data)
	piece := PieceSize(p.size)
	for i := 0; i < n; i += piece {
		p.pins = append(p.pins, sha256.Sum256(p.data[i:min(i+piece, n)]))
	}
	return p
}

// chunk returns one whole piece, the unit that each pin covers.
func (p sample) chunk(ctx context.Context, index uint32) ([]byte, error) {
	piece := PieceSize(p.size)
	start := int(index) * piece
	if start >= len(p.data) {
		return nil, ErrInvalid
	}
	return p.data[start:min(start+piece, len(p.data))], ctx.Err()
}

func (p sample) check(ctx context.Context, data []byte) error {
	if !bytes.Equal(data, p.data) {
		return ErrCorrupt
	}
	return ctx.Err()
}

func noFetch(context.Context, uint32) ([]byte, error) {
	return nil, errors.New("unexpected peer request")
}

func (p sample) get(ctx context.Context, s *Store) ([]byte, error) {
	return s.Fetch(ctx, p.digest, p.size, p.pins, p.chunk, p.check)
}

func openStore(t *testing.T, dir string, quota uint64) *Store {
	t.Helper()
	s, err := Open(t.Context(), dir, quota)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func requireError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func noObject(t *testing.T, s *Store, p sample, want error) {
	t.Helper()
	data, err := s.Read(t.Context(), p.digest, p.size)
	requireError(t, err, want)
	if data != nil {
		t.Fatal("failed Read returned data")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func expectBytes(t *testing.T, data []byte, err error, p sample) {
	t.Helper()
	must(t, err)
	if !bytes.Equal(data, p.data) {
		t.Fatal("different object bytes")
	}
}

func changeByte(t *testing.T, path string, index int) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	must(t, err)
	_, err = f.WriteAt([]byte{0xFF}, int64(index))
	must(t, err)
	must(t, f.Close())
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "artifacts")
	must(t, os.Mkdir(dir, 0o700))
	return dir
}

func TestInterruptedResumeAndCachedValidation(t *testing.T) {
	dir := privateDir(t)
	ctx := t.Context()
	p := fixture(2*ChunkSize + 3)
	s := openStore(t, dir, uint64(p.size))
	stopped := errors.New("connection dropped")
	got, err := s.Fetch(ctx, p.digest, p.size, p.pins, func(ctx context.Context, i uint32) ([]byte, error) {
		noObject(t, s, p, ErrNotFound)
		if i == 2 {
			return nil, stopped
		}
		return p.chunk(ctx, i)
	}, p.check)
	requireError(t, err, stopped)
	if got != nil {
		t.Fatal("partial result returned")
	}
	noObject(t, s, p, ErrNotFound)
	must(t, s.Close())
	must(t, s.Close())
	noObject(t, s, p, ErrClosed)

	changeByte(t, filepath.Join(dir, filename(p.digest, true)), 0)
	_, err = Open(ctx, dir, uint64(p.size-1))
	requireError(t, err, ErrQuota)
	s = openStore(t, dir, uint64(p.size))
	other := fixture(1)
	_, err = other.get(ctx, s)
	requireError(t, err, ErrQuota)
	var fetched []uint32
	refused := errors.New("policy declined")
	_, err = s.Fetch(ctx, p.digest, p.size, p.pins, func(ctx context.Context, i uint32) ([]byte, error) {
		fetched = append(fetched, i)
		return p.chunk(ctx, i)
	}, func(ctx context.Context, b []byte) error {
		noObject(t, s, p, ErrNotFound)
		_, err := p.get(ctx, s)
		requireError(t, err, ErrBusy)
		must(t, p.check(ctx, b))
		return refused
	})
	requireError(t, err, refused)
	if !slices.Equal(fetched, []uint32{0, 2}) {
		t.Fatalf("refetched %v", fetched)
	}
	noObject(t, s, p, ErrNotFound)

	got, err = s.Fetch(ctx, p.digest, p.size, p.pins, noFetch, p.check)
	expectBytes(t, got, err, p)
	got[0] ^= 1
	got, err = s.Read(ctx, p.digest, p.size)
	expectBytes(t, got, err, p)
	got[0] ^= 1
	got, err = s.Fetch(ctx, p.digest, p.size, p.pins, noFetch, func(ctx context.Context, data []byte) error {
		read, err := s.Read(ctx, p.digest, p.size)
		expectBytes(t, read, err, p)
		must(t, p.check(ctx, data))
		return refused
	})
	requireError(t, err, refused)
	if got != nil {
		t.Fatal("denied cache hit returned bytes")
	}
	must(t, s.Close())
	s = openStore(t, dir, uint64(p.size))
	got, err = s.Fetch(ctx, p.digest, p.size, p.pins, noFetch, p.check)
	expectBytes(t, got, err, p)
}

func TestRepairCorruptPublishedObject(t *testing.T) {
	dir := privateDir(t)
	ctx := t.Context()
	p := fixture(2*ChunkSize + 9)
	s := openStore(t, dir, uint64(p.size+8))
	got, err := p.get(ctx, s)
	expectBytes(t, got, err, p)
	_, err = s.Fetch(ctx, p.digest, p.size+1, p.pins, noFetch, p.check)
	requireError(t, err, ErrCorrupt)
	wrong := slices.Clone(p.pins)
	wrong[0] = p.pins[1]
	_, err = s.Fetch(ctx, p.digest, p.size, wrong, noFetch, p.check)
	requireError(t, err, ErrCorrupt)
	got, err = s.Read(ctx, p.digest, p.size)
	expectBytes(t, got, err, p)
	path := filepath.Join(dir, filename(p.digest, false))
	for _, tc := range []struct {
		index int
		alter func()
	}{
		{1, func() { changeByte(t, path, ChunkSize) }},
		{2, func() { must(t, os.Truncate(path, int64(p.size)-2)) }},
		{-1, func() { must(t, os.Truncate(path, int64(p.size)+8)) }},
	} {
		tc.alter()
		noObject(t, s, p, ErrCorrupt)
		var indexes []int
		got, err = s.Fetch(ctx, p.digest, p.size, p.pins, func(ctx context.Context, i uint32) ([]byte, error) {
			indexes = append(indexes, int(i))
			noObject(t, s, p, ErrNotFound)
			return p.chunk(ctx, i)
		}, p.check)
		expectBytes(t, got, err, p)
		if tc.index < 0 && len(indexes) != 0 || tc.index >= 0 && !slices.Equal(indexes, []int{tc.index}) {
			t.Fatalf("repair fetched %v for %d", indexes, tc.index)
		}
	}
}

func TestValidationCannotChangePublishedBytes(t *testing.T) {
	p := fixture(ChunkSize + 1)
	ctx := t.Context()
	dir := privateDir(t)
	s := openStore(t, dir, uint64(p.size))
	for _, alter := range []func([]byte){
		func(b []byte) { b[0] ^= 1 },
		func([]byte) { changeByte(t, filepath.Join(dir, filename(p.digest, true)), 0) },
	} {
		got, err := s.Fetch(ctx, p.digest, p.size, p.pins, p.chunk, func(_ context.Context, b []byte) error {
			alter(b)
			return nil
		})
		requireError(t, err, ErrCorrupt)
		if got != nil {
			t.Fatal("returned altered object")
		}
		noObject(t, s, p, ErrNotFound)
	}
	got, err := p.get(ctx, s)
	expectBytes(t, got, err, p)
	_, err = s.Fetch(ctx, p.digest, p.size, p.pins, noFetch, func(_ context.Context, b []byte) error {
		b[0] ^= 1
		return nil
	})
	requireError(t, err, ErrCorrupt)
	got, err = s.Read(ctx, p.digest, p.size)
	expectBytes(t, got, err, p)
}

// The first chunk must survive even if no Close or deferred cleanup runs.
func TestProcessExitBetweenChunks(t *testing.T) {
	p := fixture(ChunkSize + 5)
	const marker = "BUNKER_ARTIFACT_CRASH_FIXTURE"
	const child = "artifact-crash-fixture"
	if os.Getenv(marker) == "1" {
		dir, err := os.Getwd()
		must(t, err)
		if filepath.Base(dir) != child {
			t.Fatal("invalid fixture directory")
		}
		s := openStore(t, dir, uint64(p.size))
		_, err = s.Fetch(t.Context(), p.digest, p.size, p.pins, func(ctx context.Context, i uint32) ([]byte, error) {
			if i == 1 {
				os.Exit(79)
			}
			return p.chunk(ctx, i)
		}, p.check)
		t.Fatalf("child did not exit between chunks: %v", err)
	}
	dir := filepath.Join(t.TempDir(), child)
	must(t, os.Mkdir(dir, 0o700))
	bin, err := os.Executable()
	must(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-test.run=^TestProcessExitBetweenChunks$")
	cmd.Dir = dir
	cmd.Env = []string{marker + "=1"}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 79 {
		t.Fatalf("child %v %s", err, out)
	}
	s := openStore(t, dir, uint64(p.size))
	noObject(t, s, p, ErrNotFound)
	var requested []uint32
	got, err := s.Fetch(ctx, p.digest, p.size, p.pins, func(ctx context.Context, i uint32) ([]byte, error) {
		requested = append(requested, i)
		return p.chunk(ctx, i)
	}, p.check)
	expectBytes(t, got, err, p)
	if !slices.Equal(requested, []uint32{1}) {
		t.Fatalf("after crash fetched %v", requested)
	}
}
