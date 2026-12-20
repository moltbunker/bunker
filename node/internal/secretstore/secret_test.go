//go:build (darwin && cgo) || linux

package secretstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/privatefs"
	"golang.org/x/sys/unix"
)

const (
	fixtureName    = "sample_service"
	fixtureBinding = "signed-request"
	marker         = "throwaway-test-only-credential"
)

var (
	fixtureOwner = [32]byte{1, 2}
	fixtureAgent = [32]byte{3, 4}
	fixtureKey   = [32]byte{5, 6}
	fixtureNode  = [32]byte{7, 8}
)

func privateDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil || !privatefs.RuntimeDir(dir) {
		t.Fatal("private test directory")
	}
	return dir
}

func openFixture(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir, fixtureOwner, fixtureAgent, fixtureKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func expect(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("expected %v", want)
	}
}

func trusted(node [32]byte) bool { return node == fixtureNode }

func consume(value []byte) error {
	if !bytes.Equal(value, []byte(marker)) {
		return ErrConnector
	}
	return nil
}

func run(t *testing.T, s *Store, want error) {
	t.Helper()
	called := false
	err := s.Use(t.Context(), fixtureName, fixtureNode, fixtureBinding, trusted, func(v []byte) error {
		called = true
		return consume(v)
	})
	expect(t, err, want)
	if called != (want == nil) {
		t.Fatal("incorrect connector dispatch")
	}
}

func permit(t *testing.T, s *Store) {
	t.Helper()
	expect(t, s.Grant(t.Context(), fixtureName, fixtureNode, fixtureBinding, time.Now().Add(time.Hour)), nil)
}

func TestOwnerDeviceSecrets(t *testing.T) {
	dir := privateDir(t)
	ctx := t.Context()
	s := openFixture(t, dir)
	expect(t, s.Put(ctx, fixtureName, []byte(marker)), nil)
	run(t, s, ErrDenied)
	permit(t, s)
	run(t, s, nil)
	expect(t, s.Put(ctx, "another", []byte("dummy")), nil)
	items, err := s.List(ctx)
	if err != nil || len(items) != 2 || items[0].Name != "another" || items[0].Active ||
		!items[1].Active || items[1].Binding != fixtureBinding || items[1].Node != fixtureNode {
		t.Fatal("incorrect grant metadata")
	}
	names, err := os.ReadDir(dir)
	if err != nil || len(names) != 2 {
		t.Fatal("unexpected store contents")
	}
	for _, f := range names {
		raw, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal("read synthetic store")
		}
		for _, check := range []string{marker, fixtureName, fixtureBinding} {
			if bytes.Contains(raw, []byte(check)) || bytes.Contains([]byte(f.Name()), []byte(check)) {
				t.Fatal("plaintext on disk")
			}
		}
	}
	expect(t, s.Close(), nil)
	expect(t, s.Close(), nil)
	if s.key != [32]byte{} {
		t.Fatal("closed handle still has a key")
	}
	run(t, s, ErrClosed)
	s = openFixture(t, dir)
	run(t, s, nil)
	other := openFixture(t, dir)
	expect(t, other.Revoke(ctx, fixtureName), nil)
	expect(t, other.Revoke(ctx, fixtureName), nil)
	run(t, s, ErrDenied)
	permit(t, s)
	expect(t, other.Put(ctx, fixtureName, []byte(marker)), nil)
	run(t, s, ErrDenied)
	permit(t, s)
	expect(t, other.Remove(ctx, fixtureName), nil)
	expect(t, other.Remove(ctx, fixtureName), nil)
	run(t, s, ErrDenied)
	expect(t, other.Grant(ctx, fixtureName, fixtureNode, fixtureBinding, time.Now().Add(time.Minute)), ErrMissing)
	// An agent backup restored to a fresh device has no local secrets.
	run(t, openFixture(t, privateDir(t)), ErrDenied)
}

func TestTrustAndConnectorBoundaries(t *testing.T) {
	s := openFixture(t, privateDir(t))
	ctx := t.Context()
	expect(t, s.Put(ctx, fixtureName, []byte(marker)), nil)
	permit(t, s)
	reject := func([]byte) error { t.Fatal("unauthorized connector call"); return nil }
	yes := func([32]byte) bool { return true }
	expect(t, s.Use(ctx, "other", fixtureNode, fixtureBinding, yes, reject), ErrDenied)
	expect(t, s.Use(ctx, fixtureName, [32]byte{1}, fixtureBinding, yes, reject), ErrDenied)
	expect(t, s.Use(ctx, fixtureName, fixtureNode, "other", yes, reject), ErrDenied)
	expect(t, s.Use(ctx, fixtureName, fixtureNode, fixtureBinding, nil, reject), ErrDenied)
	expect(t, s.Use(ctx, fixtureName, fixtureNode, fixtureBinding, func([32]byte) bool { return false }, reject), ErrDenied)
	expect(t, s.Use(ctx, fixtureName, fixtureNode, fixtureBinding, func([32]byte) bool { panic(marker) }, reject), ErrDenied)
	var retained []byte
	for _, shouldPanic := range []bool{false, true} {
		err := s.Use(ctx, fixtureName, fixtureNode, fixtureBinding, trusted, func(v []byte) error {
			retained = v
			if shouldPanic {
				panic(string(v))
			}
			return errors.New(string(v))
		})
		if err != ErrConnector || len(retained) != len(marker) || !bytes.Equal(retained, make([]byte, len(marker))) {
			t.Fatal("private callback result was retained")
		}
	}
	// A revocation completed while verifying the requesting peer must be
	// observed before dispatch. The check runs outside the store lock.
	expect(t, s.Use(ctx, fixtureName, fixtureNode, fixtureBinding, func([32]byte) bool {
		expect(t, s.Revoke(ctx, fixtureName), nil)
		return true
	}, reject), ErrDenied)
	permit(t, s)
	expect(t, s.Use(ctx, fixtureName, fixtureNode, fixtureBinding, trusted, func(v []byte) error {
		expect(t, s.Revoke(ctx, fixtureName), nil)
		return consume(v)
	}), nil)
	run(t, s, ErrDenied)
}

func TestGrantWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := openFixture(t, privateDir(t))
		ctx := t.Context()
		expect(t, s.Put(ctx, fixtureName, []byte(marker)), nil)
		for _, d := range []time.Duration{-time.Second, 0, MaxGrant + time.Second} {
			expect(t, s.Grant(ctx, fixtureName, fixtureNode, fixtureBinding, time.Now().Add(d)), ErrInvalid)
		}
		permit(t, s)
		time.Sleep(time.Hour - time.Nanosecond)
		run(t, s, nil)
		time.Sleep(time.Nanosecond)
		run(t, s, ErrDenied)
		out, err := s.List(ctx)
		if err != nil || len(out) != 1 || out[0].Active {
			t.Fatal("stale grant")
		}
	})
}

func TestLabelsLimitsAndCancellation(t *testing.T) {
	ctx := t.Context()
	s := openFixture(t, privateDir(t))
	for _, bad := range []string{"", "..", "https://example.test", "a/b", "a\n", "x\x00", string(bytes.Repeat([]byte{'a'}, maxLabel+1))} {
		expect(t, s.Put(ctx, bad, []byte(marker)), ErrInvalid)
		expect(t, s.Grant(ctx, fixtureName, fixtureNode, bad, time.Now().Add(time.Hour)), ErrInvalid)
	}
	expect(t, s.Put(ctx, fixtureName, nil), ErrInvalid)
	expect(t, s.Put(ctx, fixtureName, make([]byte, MaxValueBytes+1)), ErrInvalid)
	expect(t, s.Put(ctx, fixtureName, make([]byte, MaxValueBytes)), nil)
	for i := 1; i < MaxSecrets; i++ {
		expect(t, s.Put(ctx, fmt.Sprintf("label%d", i), []byte(marker)), nil)
	}
	expect(t, s.Put(ctx, "extra", []byte(marker)), ErrCapacity)
	expect(t, s.Put(ctx, fixtureName, []byte(marker)), nil)
	permit(t, s)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	expect(t, s.Remove(cancelled, fixtureName), context.Canceled)
	expect(t, s.Use(cancelled, fixtureName, fixtureNode, fixtureBinding, trusted, consume), context.Canceled)
	fd, err := privatefs.OpenDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		t.Fatal("test lock")
	}
	bounded, stop := context.WithTimeout(ctx, 25*time.Millisecond)
	defer stop()
	expect(t, s.Revoke(bounded, fixtureName), context.DeadlineExceeded)
	if unix.Flock(fd, unix.LOCK_UN) != nil {
		t.Fatal("test unlock")
	}
	run(t, s, nil)
}

func TestConcurrentHandles(t *testing.T) {
	dir := privateDir(t)
	a, b := openFixture(t, dir), openFixture(t, dir)
	var wg sync.WaitGroup
	ctx := t.Context()
	for i := range 16 {
		wg.Go(func() {
			s := []*Store{a, b}[i%2]
			if err := s.Put(ctx, fmt.Sprintf("label%d", i), []byte(marker)); err != nil {
				t.Error("writer failed", err)
			}
		})
	}
	wg.Wait()
	out, err := a.List(ctx)
	if err != nil || len(out) != 16 {
		t.Fatal("lost a concurrent write")
	}
}

func TestRevocationAcrossProcesses(t *testing.T) {
	if os.Getenv("BUNKER_SECRETSTORE_TRIAL") == "revoke" {
		dir := os.Getenv("TMPDIR")
		if filepath.Base(dir) != "synthetic-store" {
			t.Fatal("invalid fixture")
		}
		// The helper can operate only on a store already authenticated
		// using these public test constants.
		s := openFixture(t, dir)
		run(t, s, nil)
		expect(t, s.Revoke(t.Context(), fixtureName), nil)
		return
	}
	dir := filepath.Join(privateDir(t), "synthetic-store")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("private directory")
	}
	s := openFixture(t, dir)
	expect(t, s.Put(t.Context(), fixtureName, []byte(marker)), nil)
	permit(t, s)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, exe, "-test.run=^TestRevocationAcrossProcesses$")
	child.Env = []string{"TMPDIR=" + dir, "BUNKER_SECRETSTORE_TRIAL=revoke"}
	if child.Run() != nil {
		t.Fatal("second process could not revoke the grant")
	}
	run(t, s, ErrDenied)
}

func TestWrongKeyAndDamagedState(t *testing.T) {
	dir := privateDir(t)
	s := openFixture(t, dir)
	expect(t, s.Put(t.Context(), fixtureName, []byte(marker)), nil)
	permit(t, s)
	for _, pins := range [][3][32]byte{
		{fixtureOwner, fixtureAgent, {20}},
		{fixtureOwner, {21}, fixtureKey},
		{{22}, fixtureAgent, fixtureKey},
	} {
		_, err := Open(dir, pins[0], pins[1], pins[2])
		expect(t, err, ErrStorage)
	}
	run(t, s, nil)
	pointer := filepath.Join(dir, head)
	old, err := os.ReadFile(pointer)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, s.Revoke(t.Context(), fixtureName), nil)
	current, err := os.ReadFile(pointer)
	if err != nil || bytes.Equal(current, old) {
		t.Fatal("unchanged head")
	}
	if os.WriteFile(pointer, old, 0600) != nil {
		t.Fatal("replay fixture")
	}
	run(t, s, ErrStorage)
	if os.WriteFile(pointer, current, 0600) != nil {
		t.Fatal("restore pointer")
	}
	run(t, s, ErrDenied)
	file := filepath.Join(dir, blobName(current))
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	digest := sha256.Sum256(raw)
	if os.WriteFile(filepath.Join(dir, blobName(digest[:])), raw, 0600) != nil ||
		os.WriteFile(pointer, digest[:], 0600) != nil {
		t.Fatal("corrupt the encrypted fixture")
	}
	run(t, s, ErrStorage)
	expect(t, s.Put(t.Context(), fixtureName, []byte(marker)), ErrStorage)
}

func TestPrivatePathOnly(t *testing.T) {
	dir := privateDir(t)
	target := filepath.Join(dir, "store")
	if os.Mkdir(target, 0700) != nil {
		t.Fatal("create private directory")
	}
	s := openFixture(t, target)
	alias := filepath.Join(dir, "alias")
	if os.Symlink(target, alias) != nil {
		t.Fatal("symlink fixture")
	}
	_, err := Open(alias, fixtureOwner, fixtureAgent, fixtureKey)
	expect(t, err, ErrStorage)
	if os.Chmod(target, 0755) != nil {
		t.Fatal("change directory permissions")
	}
	run(t, s, ErrStorage)
	if os.Chmod(target, 0700) != nil {
		t.Fatal("restore permissions")
	}
	name := filepath.Join(target, head)
	other := filepath.Join(dir, "unrelated")
	if os.Link(name, other) != nil {
		t.Fatal("hardlink fixture")
	}
	run(t, s, ErrStorage)
	if os.Remove(name) != nil || os.Symlink(other, name) != nil {
		t.Fatal("link fixture")
	}
	expect(t, s.Put(t.Context(), fixtureName, []byte(marker)), ErrStorage)
	if os.Rename(target, filepath.Join(dir, "old")) != nil || os.Mkdir(target, 0700) != nil {
		t.Fatal("replace directory")
	}
	run(t, s, ErrStorage)
}
