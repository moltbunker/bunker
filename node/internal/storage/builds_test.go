package storage

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/testkit"
)

type buildFixture struct {
	e       *policy.Evaluator
	store   *Store
	head    policy.Head
	signed  []byte
	clock   *testkit.Clock
	request policy.Request
	chain   []policy.SignedGrant
	b       BuildReservation
}

func buildHash(label string) policy.Digest {
	return sha256.Sum256([]byte("disposable-build-test/" + label))
}

func buildKey(label string) ed25519.PrivateKey {
	seed := buildHash(label)
	return ed25519.NewKeyFromSeed(seed[:])
}

func signedBuild(t *testing.T, network, owner, author, builder string, previous *buildFixture) buildFixture {
	t.Helper()
	const now = 1800000000
	private := buildKey(owner)
	defer clear(private)
	pub := func(k ed25519.PrivateKey) policy.Key { return policy.Key(k.Public().(ed25519.PublicKey)) }
	sign := func(raw []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := records.Seal(private, raw)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	b := BuildReservation{ID: buildHash("attempt"), Revision: buildHash("revision"), Resource: buildHash("inputs"), Destination: buildHash(builder), Limit: 2}
	binding := policy.Binding{
		Scope:  policy.Scope{Binding: "compile", Operation: policy.Build, Class: policy.Public, Resource: b.Resource, Destination: b.Destination},
		Phases: policy.Plan | policy.Admission, Maximum: policy.Limits{InputBytes: 4096},
	}
	h := policy.Head{Network: network, Audience: pub(buildKey("node")), Generation: 1, NotBefore: now - 5, Expires: now + 120, Bindings: []policy.Binding{binding}}
	var e *policy.Evaluator
	var store *Store
	var signed []byte
	clock := testkit.NewClock(time.Unix(now, 0))
	if previous == nil {
		raw, err := h.Payload()
		signed = sign(raw, err)
		a := policy.Anchor{Network: network, Owner: pub(private), Audience: h.Audience, Generation: 1, Head: sha256.Sum256(raw)}
		e, err = policy.New(a, h, signed, clock)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		e, clock, store = previous.e, previous.clock, previous.store
		a := e.Anchor()
		h.Generation, h.Previous = a.Generation+1, a.Head
		signed = sign(h.Payload())
		var err error
		if store != nil {
			err = store.AdvanceBuildAuthority(t.Context(), e, h, signed)
		} else {
			err = e.Advance(t.Context(), h, signed)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	a := e.Anchor()
	g := policy.Grant{
		Network: network, Audience: a.Audience, Head: a.Head, Generation: a.Generation, ID: buildHash(fmt.Sprintf("grant-%d-%s", a.Generation, author)),
		Issuer: a.Owner, Subject: pub(buildKey(author)), NotBefore: now, Expires: now + 60, Permission: binding,
	}
	return buildFixture{
		e: e, clock: clock, b: b, store: store, head: h, signed: signed,
		request: policy.Request{Network: network, Audience: a.Audience, Principal: g.Subject, Generation: a.Generation,
			Phase: policy.Admission, Scope: binding.Scope, Usage: policy.Limits{InputBytes: 256}},
		chain: []policy.SignedGrant{{Grant: g, Signature: sign(g.Payload())}},
	}
}

func defaultBuild(t *testing.T) buildFixture {
	t.Helper()
	return signedBuild(t, "lab", "owner", "author", "builder", nil)
}

func (f buildFixture) install(t *testing.T, s *Store) buildFixture {
	t.Helper()
	a := f.e.Anchor()
	if err := s.BindPeer(t.Context(), a.Audience[:]); err != nil {
		t.Fatal(err)
	}
	e, err := s.InitializeBuildAuthority(t.Context(), a, f.signed, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	f.e, f.store = e, s
	return f
}

func (f buildFixture) check(t *testing.T, s *Store, want BuildReceipt, wantErr error) {
	t.Helper()
	got, err := s.ReserveBuild(t.Context(), f.e, f.request, f.chain, f.b)
	if got != want || !errors.Is(err, wantErr) {
		t.Fatalf("reservation %+v, %v, want %+v, %v", got, err, want, wantErr)
	}
}

func TestBuildRevisionBudget(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	f := defaultBuild(t).install(t, s)
	f.check(t, s, BuildReceipt{Ordinal: 1}, nil)
	f.check(t, s, BuildReceipt{Ordinal: 1, Replay: true}, nil)
	changed := f
	changed.request.Usage.InputBytes++
	changed.check(t, s, BuildReceipt{}, ErrBuildConflict)
	changed = f
	changed.b.Revision = buildHash("new revision")
	changed.check(t, s, BuildReceipt{}, ErrBuildConflict)
	changed.b.ID = buildHash("new operation")
	changed.b.Limit = 1
	changed.check(t, s, BuildReceipt{Ordinal: 1}, nil)
	changed.b.ID = buildHash("incompatible cap")
	changed.b.Limit = 2
	changed.check(t, s, BuildReceipt{}, ErrBuildConflict)
	changed.b.Limit = 1
	changed.check(t, s, BuildReceipt{}, ErrBuildQuota)

	renewed := signedBuild(t, "lab", "owner", "author", "builder", &f)
	f.check(t, s, BuildReceipt{}, policy.ErrStale)
	renewed.check(t, s, BuildReceipt{Ordinal: 1, Replay: true}, nil)
	rotated := signedBuild(t, "lab", "owner", "author", "other-builder", &renewed)
	rotated.check(t, s, BuildReceipt{}, ErrBuildConflict)
	// A different author may reuse the ID, but must share the revision budget.
	second := signedBuild(t, "lab", "owner", "other-author", "other-builder", &rotated)
	second.check(t, s, BuildReceipt{Ordinal: 2}, nil)
	second.check(t, s, BuildReceipt{Ordinal: 2, Replay: true}, nil)
	third := signedBuild(t, "lab", "owner", "last-author", "last-builder", &second)
	third.check(t, s, BuildReceipt{}, ErrBuildQuota)
	signedBuild(t, "other", "owner", "author", "builder", nil).install(t, s).check(t, s, BuildReceipt{Ordinal: 1}, nil)
	signedBuild(t, "lab", "other-owner", "author", "builder", nil).check(t, s, BuildReceipt{}, policy.ErrStale)
}

func TestBuildSignedAdmission(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	defaultBuild(t).install(t, s)
	for name, mutate := range map[string]func(*buildFixture){
		"missing-evaluator": func(f *buildFixture) { f.e = nil },
		"no-grant":          func(f *buildFixture) { f.chain = nil },
		"deep-chain":        func(f *buildFixture) { f.chain = make([]policy.SignedGrant, policy.MaxDelegations+2) },
		"oversized":         func(f *buildFixture) { f.chain[0].Signature = make([]byte, 4097) },
		"unsigned":          func(f *buildFixture) { f.chain[0].Signature = nil },
		"forged":            func(f *buildFixture) { f.chain[0].Signature[0] ^= 1 },
		"edited-grant":      func(f *buildFixture) { f.chain[0].Grant.Expires++ },
		"author":            func(f *buildFixture) { f.request.Principal = f.request.Audience },
		"network":           func(f *buildFixture) { f.request.Network = "other" },
		"preview":           func(f *buildFixture) { f.request.Phase = policy.Plan },
		"dispatch":          func(f *buildFixture) { f.request.Phase = policy.Dispatch },
		"other-action":      func(f *buildFixture) { f.request.Scope.Operation = policy.ProposeRelease },
		"confidential":      func(f *buildFixture) { f.request.Scope.Class = policy.OwnerPrivate },
		"wrong-inputs":      func(f *buildFixture) { f.b.Resource = buildHash("alternate") },
		"wrong-builder":     func(f *buildFixture) { f.b.Destination = buildHash("alternate") },
		"rebind-scope": func(f *buildFixture) {
			f.b.Destination = buildHash("alternate")
			f.request.Scope.Destination = f.b.Destination
		},
		"too-large":     func(f *buildFixture) { f.request.Usage.InputBytes = 4097 },
		"no-revision":   func(f *buildFixture) { f.b.Revision = policy.Digest{} },
		"no-operation":  func(f *buildFixture) { f.b.ID = policy.Digest{} },
		"no-cap":        func(f *buildFixture) { f.b.Limit = 0 },
		"excessive-cap": func(f *buildFixture) { f.b.Limit = 3 },
	} {
		t.Run(name, func(t *testing.T) {
			f := defaultBuild(t)
			mutate(&f)
			f.check(t, s, BuildReceipt{}, policy.ErrDenied)
		})
	}
	f := defaultBuild(t)
	f.check(t, s, BuildReceipt{Ordinal: 1}, nil)
	f.chain[0].Signature[0] ^= 1
	f.check(t, s, BuildReceipt{}, policy.ErrDenied)
	f = defaultBuild(t)
	f.clock.Advance(time.Minute)
	f.check(t, s, BuildReceipt{}, policy.ErrStale)
}

func TestBuildConcurrent(t *testing.T) {
	for _, same := range []bool{false, true} {
		t.Run(fmt.Sprintf("same-id-%t", same), func(t *testing.T) {
			s := mustOpen(t, privateDir(t))
			f := defaultBuild(t).install(t, s)
			const n = 24
			var wg sync.WaitGroup
			type outcome struct {
				receipt BuildReceipt
				err     error
			}
			out := make(chan outcome, n)
			ready := make(chan struct{})
			for i := range n {
				wg.Go(func() {
					b := f.b
					if !same {
						b.ID = buildHash(fmt.Sprintf("id-%d", i))
					}
					<-ready
					r, err := s.ReserveBuild(t.Context(), f.e, f.request, f.chain, b)
					out <- outcome{r, err}
				})
			}
			close(ready)
			wg.Wait()
			close(out)
			var first, second, replays, denied int
			for x := range out {
				switch {
				case errors.Is(x.err, ErrBuildQuota) && x.receipt == (BuildReceipt{}):
					denied++
				case x.err != nil:
					t.Fatal(x.err)
				case x.receipt == (BuildReceipt{Ordinal: 1}):
					first++
				case x.receipt == (BuildReceipt{Ordinal: 2}):
					second++
				case x.receipt == (BuildReceipt{Ordinal: 1, Replay: true}):
					replays++
				default:
					t.Fatal("unexpected receipt", x.receipt)
				}
			}
			if first != 1 || (same && (second != 0 || replays != n-1)) || (!same && (second != 1 || denied != n-2)) {
				t.Fatal("wrong number of attempts", first, second, replays, denied)
			}
		})
	}
}

func TestBuildRecheckAcrossWait(t *testing.T) {
	for _, kind := range []string{"expire", "revoke", "cancel", "revoke-replay", "expire-at-cap", "revoke-conflict"} {
		t.Run(kind, func(t *testing.T) {
			s := mustOpen(t, privateDir(t))
			defaultBuild(t).install(t, s)
			f := defaultBuild(t)
			replay := kind == "revoke-replay" || kind == "expire-at-cap" || kind == "revoke-conflict"
			if replay {
				f.check(t, s, BuildReceipt{Ordinal: 1}, nil)
			}
			if kind == "expire-at-cap" {
				f.b.ID = buildHash("second")
				f.check(t, s, BuildReceipt{Ordinal: 2}, nil)
				f.b.ID = buildHash("third")
			}
			if kind == "revoke-conflict" {
				f.request.Usage.InputBytes++
			}
			// Hold the only connection until preflight has finished.
			ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			conn, err := s.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			waits := s.db.Stats().WaitCount
			request, cancel := context.WithCancel(ctx)
			defer cancel()
			result := make(chan error, 1)
			go func() {
				r, err := s.ReserveBuild(request, f.e, f.request, f.chain, f.b)
				if r != (BuildReceipt{}) {
					err = fmt.Errorf("uncommitted receipt %+v", r)
				}
				result <- err
			}()
			for s.db.Stats().WaitCount == waits {
				select {
				case <-ctx.Done():
					t.Fatal("request never entered database wait")
				case err := <-result:
					t.Fatal("unexpected early result", err)
				case <-time.After(time.Millisecond):
				}
			}
			next := defaultBuild(t)
			want := policy.ErrStale
			switch kind {
			case "expire", "expire-at-cap":
				f.clock.Advance(time.Minute)
			case "cancel":
				cancel()
				want = context.Canceled
			default:
				// A memory-only rotation invalidates the waiting request
				// but cannot change the persistent build authority.
				signedBuild(t, "lab", "owner", "author", "builder", &f)
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-result:
				if !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
			case <-ctx.Done():
				t.Fatal("admission stalled after database wait")
			}
			next.check(t, s, BuildReceipt{Ordinal: 1, Replay: replay}, nil)
		})
	}
}

func TestBuildInterruptedWrite(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	f := defaultBuild(t).install(t, s)
	execute := func(sql string) {
		t.Helper()
		if _, err := s.db.ExecContext(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	execute("CREATE TEMP TRIGGER fail_build BEFORE INSERT ON build_reservation BEGIN SELECT RAISE(ABORT,'test failure'); END")
	r, err := s.ReserveBuild(t.Context(), f.e, f.request, f.chain, f.b)
	if err == nil || r != (BuildReceipt{}) {
		t.Fatal("accepted failed insert")
	}
	execute("DROP TRIGGER fail_build")
	execute("CREATE TEMP TRIGGER lost_build AFTER INSERT ON build_reservation BEGIN DELETE FROM build_reservation; END")
	f.check(t, s, BuildReceipt{}, ErrState)
	execute("DROP TRIGGER lost_build")
	f.check(t, s, BuildReceipt{Ordinal: 1}, nil)
	execute("DELETE FROM build_reservation")
	f.check(t, s, BuildReceipt{}, ErrState)
	f.b.ID = buildHash("other attempt")
	f.check(t, s, BuildReceipt{}, ErrState)
}

func TestBuildCrashRecovery(t *testing.T) {
	if os.Getenv("BUNKER_BUILD_TEST_CHILD") == "after" {
		dir, err := os.Getwd()
		if err != nil || filepath.Base(dir) != "build-quota-fixture" {
			t.Fatal("unexpected working directory")
		}
		s := mustOpen(t, dir)
		defaultBuild(t).install(t, s).check(t, s, BuildReceipt{Ordinal: 1}, nil)
		os.Exit(78)
	}
	dir := filepath.Join(privateDir(t), "build-quota-fixture")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestBuildCrashRecovery$")
	cmd.Dir = dir
	cmd.Env = []string{"BUNKER_BUILD_TEST_CHILD=after"}
	var exit *exec.ExitError
	if data, err := cmd.CombinedOutput(); !errors.As(err, &exit) || exit.ExitCode() != 78 {
		t.Fatalf("expected abrupt exit: %v %.320s", err, data)
	}
	s := mustOpen(t, dir)
	if !s.Recovered() {
		t.Fatal("abrupt exit went undetected")
	}
	f := defaultBuild(t)
	f.check(t, s, BuildReceipt{Ordinal: 1, Replay: true}, nil)
	f.b.ID = buildHash("second")
	f.check(t, s, BuildReceipt{Ordinal: 2}, nil)
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	f.check(t, s, BuildReceipt{Ordinal: 2, Replay: true}, nil)
	f.b.ID = buildHash("third")
	f.check(t, s, BuildReceipt{}, ErrBuildQuota)
}

func TestBuildQuotaUpgrade(t *testing.T) {
	dir := privateDir(t)
	names, err := fs.Glob(schema, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	old := fstest.MapFS{}
	for _, name := range names {
		if name >= "00009_" {
			continue
		}
		data, err := fs.ReadFile(schema, name)
		if err != nil {
			t.Fatal(err)
		}
		old[name] = &fstest.MapFile{Data: data}
	}
	s, err := open(t.Context(), dir, old)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	prior, err := s.BeginIntent(t.Context(), "cli:fixture", "operation", buildHash("legacy plan"), testApproval)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	current := mustOpen(t, dir)
	got, err := current.InspectIntent(t.Context(), "cli:fixture", prior.ID)
	if err != nil || got.Digest != prior.Digest || got.ID != prior.ID || current.Generation() != 2 || current.Recovered() {
		t.Fatal("migration lost prior state", err)
	}
	defaultBuild(t).install(t, current).check(t, current, BuildReceipt{Ordinal: 1}, nil)
}
