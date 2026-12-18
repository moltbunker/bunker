package artifacts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func waitFor[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-ctx.Done():
		t.Fatal("operation stalled")
		var zero T
		return zero
	}
}

func TestInFlightReservationExcludesOvercommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := fixture(ChunkSize + 3)
	other := fixture(1)
	s := openStore(t, privateDir(t), uint64(p.size))
	entered := make(chan struct{})
	resume := make(chan struct{})
	result := make(chan error, 1)
	denied := errors.New("source refused")
	go func() {
		_, err := s.Fetch(ctx, p.digest, p.size, p.pins, func(ctx context.Context, _ uint32) ([]byte, error) {
			close(entered)
			select {
			case <-resume:
				return nil, denied
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}, p.check)
		result <- err
	}()
	waitFor(t, ctx, entered)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := p.get(ctx, s); !errors.Is(err, ErrBusy) {
				t.Errorf("duplicate: %v", err)
			}
			if _, err := other.get(ctx, s); !errors.Is(err, ErrQuota) {
				t.Errorf("overcommit: %v", err)
			}
			if _, err := s.Read(ctx, p.digest, p.size); !errors.Is(err, ErrNotFound) {
				t.Errorf("unverified read: %v", err)
			}
		})
	}
	wg.Wait()
	close(resume)
	requireError(t, waitFor(t, ctx, result), denied)
	got, err := other.get(ctx, s)
	expectBytes(t, got, err, other)
}

func TestReleaseUnusedReservationOnFailedRetry(t *testing.T) {
	dir := privateDir(t)
	p := fixture(2 * ChunkSize)
	must(t, os.WriteFile(filepath.Join(dir, filename(p.digest, true)), p.data[:ChunkSize], 0o600))
	s := openStore(t, dir, uint64(p.size))
	ctx := t.Context()
	denied := errors.New("source refused")
	_, err := s.Fetch(ctx, p.digest, p.size, p.pins, func(context.Context, uint32) ([]byte, error) { return nil, denied }, p.check)
	requireError(t, err, denied)
	other := fixture(ChunkSize)
	got, err := other.get(ctx, s)
	expectBytes(t, got, err, other)
	_, err = p.get(ctx, s)
	requireError(t, err, ErrQuota)
}

func TestIndependentTransfersValidateConcurrently(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	const count = 8
	var quota uint64
	inputs := make([]sample, count)
	for i := range inputs {
		inputs[i] = fixture(ChunkSize + 7 + i)
		quota += uint64(inputs[i].size)
	}
	s := openStore(t, privateDir(t), quota)
	arrived := make(chan struct{}, count)
	resume := make(chan struct{})
	result := make(chan error, count)
	for _, p := range inputs {
		go func() {
			_, err := s.Fetch(ctx, p.digest, p.size, p.pins, p.chunk, func(ctx context.Context, b []byte) error {
				arrived <- struct{}{}
				select {
				case <-resume:
					return p.check(ctx, b)
				case <-ctx.Done():
					return ctx.Err()
				}
			})
			result <- err
		}()
	}
	for range count {
		waitFor(t, ctx, arrived)
	}
	for _, p := range inputs {
		noObject(t, s, p, ErrNotFound)
	}
	close(resume)
	for range count {
		must(t, waitFor(t, ctx, result))
	}
	for _, p := range inputs {
		got, err := s.Read(ctx, p.digest, p.size)
		expectBytes(t, got, err, p)
	}
}

func TestCloseCancelsCallbackAndRejectsLatePublish(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := fixture(17)
	dir := privateDir(t)
	s := openStore(t, dir, MaxSize)
	entered := make(chan struct{})
	stopped := make(chan struct{})
	resume := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, err := s.Fetch(ctx, p.digest, p.size, p.pins, p.chunk, func(op context.Context, _ []byte) error {
			close(entered)
			<-op.Done()
			close(stopped)
			select {
			case <-resume:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		result <- err
	}()
	waitFor(t, ctx, entered)
	must(t, s.Close())
	waitFor(t, ctx, stopped)
	newStore := openStore(t, dir, MaxSize)
	noObject(t, newStore, p, ErrNotFound)
	close(resume)
	err := waitFor(t, ctx, result)
	if !errors.Is(err, ErrClosed) && !errors.Is(err, context.Canceled) {
		t.Fatalf("late publish: %v", err)
	}
	noObject(t, newStore, p, ErrNotFound)
	got, err := newStore.Fetch(ctx, p.digest, p.size, p.pins, noFetch, p.check)
	expectBytes(t, got, err, p)
}

func TestCanceledOperations(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dir := privateDir(t)
	p := fixture(9)
	_, err := Open(ctx, dir, MaxSize)
	requireError(t, err, context.Canceled)
	s := openStore(t, dir, MaxSize)
	_, err = s.Read(ctx, p.digest, p.size)
	requireError(t, err, context.Canceled)
	_, err = p.get(ctx, s)
	requireError(t, err, context.Canceled)
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	_, err = s.Fetch(ctx, p.digest, p.size, p.pins, p.chunk, func(context.Context, []byte) error {
		cancel()
		return nil
	})
	requireError(t, err, context.Canceled)
	noObject(t, s, p, ErrNotFound)
	got, err := s.Fetch(t.Context(), p.digest, p.size, p.pins, noFetch, p.check)
	expectBytes(t, got, err, p)
}
