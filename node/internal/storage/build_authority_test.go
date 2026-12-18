package storage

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
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

func buildSuccessor(t *testing.T, builder string) buildFixture {
	t.Helper()
	prev := defaultBuild(t)
	return signedBuild(t, "lab", "owner", "author", builder, &prev)
}

func loadBuild(t *testing.T, s *Store, f buildFixture) buildFixture {
	t.Helper()
	e, err := s.LoadBuildAuthority(t.Context(), f.e.Anchor(), f.clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckBuildAuthority(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	f.e, f.store = e, s
	return f
}

func TestBuildAuthorityRequiresPin(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	ctx := t.Context()
	f := defaultBuild(t)
	a := f.e.Anchor()
	reject := func(e *policy.Evaluator, err error) {
		t.Helper()
		if e != nil || err == nil {
			t.Fatal("untrusted authority accepted")
		}
	}
	reject(s.InitializeBuildAuthority(ctx, a, f.signed, f.clock))
	f.check(t, s, BuildReceipt{}, policy.ErrDenied)
	if err := s.BindPeer(ctx, a.Audience[:]); err != nil {
		t.Fatal(err)
	}
	reject(s.LoadBuildAuthority(ctx, a, f.clock))
	f.check(t, s, BuildReceipt{}, policy.ErrStale)
	if err := s.CheckBuildAuthority(ctx, f.e); !errors.Is(err, policy.ErrStale) {
		t.Fatal("missing launch pin", err)
	}
	for _, change := range []func(*policy.Anchor){
		func(a *policy.Anchor) { a.Network = "other" },
		func(a *policy.Anchor) { a.Owner[0] ^= 1 },
		func(a *policy.Anchor) { a.Audience[0] ^= 1 },
		func(a *policy.Anchor) { a.Generation++ },
		func(a *policy.Anchor) { a.Head[0] ^= 1 },
	} {
		wrong := a
		change(&wrong)
		reject(s.InitializeBuildAuthority(ctx, wrong, f.signed, f.clock))
	}
	bad := bytes.Clone(f.signed)
	bad[len(bad)-1] ^= 1
	reject(s.InitializeBuildAuthority(ctx, a, bad, f.clock))
	reject(s.InitializeBuildAuthority(ctx, a, nil, f.clock))
	reject(s.InitializeBuildAuthority(ctx, a, make([]byte, maxBuildHead+1), f.clock))
	reject(s.LoadBuildAuthority(ctx, a, f.clock))
	f = f.install(t, s)
	f = f.install(t, s) // Exact local provisioning retry.
	f.check(t, s, BuildReceipt{Ordinal: 1}, nil)
	for _, conflict := range []buildFixture{
		signedBuild(t, "lab", "other-owner", "author", "builder", nil),
		signedBuild(t, "lab", "owner", "author", "other-builder", nil),
		buildSuccessor(t, "builder"),
	} {
		reject(s.InitializeBuildAuthority(ctx, conflict.e.Anchor(), conflict.signed, conflict.clock))
		reject(s.LoadBuildAuthority(ctx, conflict.e.Anchor(), conflict.clock))
		conflict.check(t, s, BuildReceipt{}, policy.ErrStale)
	}
	f.check(t, s, BuildReceipt{Ordinal: 1, Replay: true}, nil)
	if _, err := s.db.ExecContext(ctx, "UPDATE build_authority SET signed_head=zeroblob(16)"); err != nil {
		t.Fatal(err)
	}
	reject(s.LoadBuildAuthority(ctx, a, f.clock))
	reject(s.InitializeBuildAuthority(ctx, a, f.signed, f.clock))
	if err := s.CheckBuildAuthority(ctx, f.e); !errors.Is(err, policy.ErrStale) {
		t.Fatal("corrupt head allowed launch", err)
	}
	f.check(t, s, BuildReceipt{}, policy.ErrStale)
	next := buildSuccessor(t, "builder")
	if err := s.AdvanceBuildAuthority(ctx, f.e, next.head, next.signed); !errors.Is(err, policy.ErrStale) {
		t.Fatal("overwrote corrupt predecessor", err)
	}
}

func TestBuildAuthorityCrashRecovery(t *testing.T) {
	if os.Getenv("BUNKER_BUILD_ROTATION_CHILD") == "commit" {
		dir, err := os.Getwd()
		if err != nil || filepath.Base(dir) != "build-rotation-fixture" {
			t.Fatal("unexpected working directory")
		}
		s := mustOpen(t, dir)
		f := defaultBuild(t).install(t, s)
		f.check(t, s, BuildReceipt{Ordinal: 1}, nil)
		next := buildSuccessor(t, "builder")
		if err := s.AdvanceBuildAuthority(t.Context(), f.e, next.head, next.signed); err != nil {
			t.Fatal(err)
		}
		os.Exit(79)
	}
	dir := filepath.Join(privateDir(t), "build-rotation-fixture")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestBuildAuthorityCrashRecovery$")
	cmd.Dir = dir
	cmd.Env = []string{"BUNKER_BUILD_ROTATION_CHILD=commit"}
	var exit *exec.ExitError
	if data, err := cmd.CombinedOutput(); !errors.As(err, &exit) || exit.ExitCode() != 79 {
		t.Fatalf("expected abrupt exit: %v %.320s", err, data)
	}
	s := mustOpen(t, dir)
	if !s.Recovered() {
		t.Fatal("abrupt exit went undetected")
	}
	// Reconstruct both pins independently of anything on disk.
	old, next := defaultBuild(t), buildSuccessor(t, "builder")
	if e, err := s.LoadBuildAuthority(ctx, old.e.Anchor(), old.clock); e != nil || !errors.Is(err, policy.ErrStale) {
		t.Fatal("loaded stale head", err)
	}
	if e, err := s.InitializeBuildAuthority(ctx, old.e.Anchor(), old.signed, old.clock); e != nil || !errors.Is(err, policy.ErrStale) {
		t.Fatal("reset stale head", err)
	}
	if err := s.CheckBuildAuthority(ctx, old.e); !errors.Is(err, policy.ErrStale) {
		t.Fatal("stale launch", err)
	}
	old.check(t, s, BuildReceipt{}, policy.ErrStale)
	old.b.ID = buildHash("second")
	old.check(t, s, BuildReceipt{}, policy.ErrStale)
	next = loadBuild(t, s, next)
	next.check(t, s, BuildReceipt{Ordinal: 1, Replay: true}, nil)
	next.b.ID = old.b.ID
	next.check(t, s, BuildReceipt{Ordinal: 2}, nil)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if s.Recovered() {
		t.Fatal("clean restart marked dirty")
	}
	old.check(t, s, BuildReceipt{}, policy.ErrStale)
	next = loadBuild(t, s, next)
	next.b.ID = buildHash("third")
	next.check(t, s, BuildReceipt{}, ErrBuildQuota)
}

func TestBuildAuthorityAtomicity(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	f := defaultBuild(t).install(t, s)
	next := buildSuccessor(t, "builder")
	ctx := t.Context()
	a := f.e.Anchor()
	execSQL := func(stmt string) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	reject := func(ctx context.Context, h policy.Head, sig []byte) {
		t.Helper()
		if err := s.AdvanceBuildAuthority(ctx, f.e, h, sig); err == nil {
			t.Fatal("advanced without a valid durable successor")
		}
		if f.e.Anchor() != a {
			t.Fatal("published uncommitted successor")
		}
		loadBuild(t, s, f)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	reject(canceled, next.head, next.signed)
	changed := next.head
	changed.Previous[0] ^= 1
	reject(ctx, changed, next.signed)
	changed = next.head
	changed.Generation++
	reject(ctx, changed, next.signed)
	changed = next.head
	changed.Expires++
	reject(ctx, changed, next.signed)
	reject(ctx, next.head, f.signed)
	execSQL("CREATE TEMP TRIGGER lose_head AFTER UPDATE ON build_authority BEGIN DELETE FROM build_authority; END")
	reject(ctx, next.head, next.signed)
	execSQL("DROP TRIGGER lose_head")
	// The guarded transaction must abort even when authority metadata changes
	// after the initial check but before the fresh receipt is committed.
	execSQL("CREATE TEMP TRIGGER lose_auth AFTER INSERT ON build_reservation BEGIN DELETE FROM build_authority; END")
	f.check(t, s, BuildReceipt{}, policy.ErrStale)
	execSQL("DROP TRIGGER lose_auth")
	f.check(t, s, BuildReceipt{Ordinal: 1}, nil)
	if err := s.AdvanceBuildAuthority(ctx, f.e, next.head, next.signed); err != nil {
		t.Fatal(err)
	}
	if f.e.Anchor() != next.e.Anchor() {
		t.Fatal("committed head missing in evaluator")
	}
	loadBuild(t, s, next).check(t, s, BuildReceipt{Ordinal: 1, Replay: true}, nil)
}

func TestBuildAuthorityCompetition(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	current := defaultBuild(t).install(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type rotation struct {
		prior, next buildFixture
		err         error
	}
	const count = 8
	rotations := make(chan rotation, count)
	type admission struct {
		receipt BuildReceipt
		err     error
	}
	admissions := make(chan admission, count)
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := range count {
		prior := current
		if i%2 == 0 {
			prior = loadBuild(t, s, current)
		}
		next := buildSuccessor(t, fmt.Sprintf("builder-%d", i))
		group.Go(func() {
			<-start
			err := s.AdvanceBuildAuthority(ctx, prior.e, next.head, next.signed)
			rotations <- rotation{prior, next, err}
		})
		group.Go(func() {
			<-start
			r, err := s.ReserveBuild(ctx, prior.e, prior.request, prior.chain, prior.b)
			admissions <- admission{r, err}
		})
	}
	close(start)
	group.Wait()
	if ctx.Err() != nil {
		t.Fatal("rotation or admission lock stalled")
	}
	close(rotations)
	close(admissions)
	var winner *buildFixture
	for x := range rotations {
		if x.err == nil {
			if winner != nil || x.prior.e.Anchor() != x.next.e.Anchor() {
				t.Fatal("multiple or inconsistent successors")
			}
			winner = &x.next
		} else if !errors.Is(x.err, policy.ErrStale) {
			t.Fatal(x.err)
		}
	}
	if winner == nil {
		t.Fatal("no successor committed")
	}
	var charged, replayed int
	for x := range admissions {
		if x.err == nil {
			if x.receipt.Ordinal != 1 {
				t.Fatal("wrong ordinal")
			}
			if x.receipt.Replay {
				replayed++
			} else {
				charged++
			}
		} else if !errors.Is(x.err, policy.ErrStale) || x.receipt != (BuildReceipt{}) {
			t.Fatal(x.err, x.receipt)
		}
	}
	if charged > 1 || replayed > 0 && charged == 0 {
		t.Fatal("inconsistent receipt history")
	}
	defaultBuild(t).check(t, s, BuildReceipt{}, policy.ErrStale)
	live := loadBuild(t, s, *winner)
	live.b.ID = buildHash("after rotation")
	live.check(t, s, BuildReceipt{Ordinal: uint32(charged + 1)}, nil)
}

func TestBuildAuthorityExpiredRenewal(t *testing.T) {
	dir := privateDir(t)
	s := mustOpen(t, dir)
	f := defaultBuild(t).install(t, s)
	old := f.e.Anchor()
	h := buildSuccessor(t, "builder").head
	h.NotBefore = f.head.Expires
	h.Expires = h.NotBefore + 120
	sign := func(h policy.Head) (policy.Anchor, []byte) {
		t.Helper()
		raw, err := h.Payload()
		if err != nil {
			t.Fatal(err)
		}
		key := buildKey("owner")
		defer clear(key)
		sig, err := records.Seal(key, raw)
		if err != nil {
			t.Fatal(err)
		}
		a := old
		a.Generation = h.Generation
		a.Head = sha256.Sum256(raw)
		return a, sig
	}
	expected, sig := sign(h)
	ctx := t.Context()
	reject := func(a policy.Anchor, h policy.Head, sig []byte) {
		t.Helper()
		if got, err := s.RenewBuildAuthority(ctx, a, h, sig, f.clock); err == nil || got != nil {
			t.Fatal("accepted invalid renewal")
		}
	}
	active := buildSuccessor(t, "builder")
	reject(old, active.head, active.signed)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(120 * time.Second)
	s = mustOpen(t, dir)
	if e, err := s.LoadBuildAuthority(ctx, old, f.clock); e != nil || !errors.Is(err, policy.ErrStale) {
		t.Fatal("reopened expired authority", err)
	}
	if err := s.CheckBuildAuthority(ctx, f.e); !errors.Is(err, policy.ErrStale) {
		t.Fatal("expired launch authority", err)
	}
	wrong := old
	wrong.Head[0] ^= 1
	reject(wrong, h, sig)
	reject(old, active.head, active.signed)
	reject(old, h, f.signed)
	future := h
	future.NotBefore++
	_, futureSig := sign(future)
	reject(old, future, futureSig)
	current, err := s.RenewBuildAuthority(ctx, old, h, sig, f.clock)
	if err != nil || current == nil || current.Anchor() != expected {
		t.Fatal("renew signed successor", err)
	}
	if err := s.CheckBuildAuthority(ctx, current); err != nil {
		t.Fatal(err)
	}
	reject(old, h, sig)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if got, err := s.LoadBuildAuthority(ctx, expected, f.clock); err != nil || got == nil || got.Anchor() != expected {
		t.Fatal("renewed head after restart", err)
	}
}
