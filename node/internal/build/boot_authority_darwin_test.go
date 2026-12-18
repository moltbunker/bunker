package build

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/policy"
)

// A synthetic public recipe with a real signed proposal, policy, grant and
// SQLite admission. The clock moves independently of process deadlines.
func bootWatchFixture(t *testing.T) (*admission, credentials, string) {
	t.Helper()
	builder, _ := testKey(t)
	p := Preview{Network: "research", Plan: policy.Digest{1}, Revision: policy.Digest{2}, Limit: 2,
		Environment: Environment{Builder: builder, Image: policy.Digest{1}, Toolchain: policy.Digest{2}, Packer: policy.Digest{3}, Harness: policy.Digest{4}},
		Binding: policy.Binding{
			Scope:  policy.Scope{Binding: "build", Operation: policy.Build, Class: policy.Public, Resource: policy.Digest{3}, Destination: policy.Digest{4}},
			Phases: policy.Plan | policy.Admission | policy.Invocation, Maximum: policy.Limits{InputBytes: 20000},
		},
	}
	c := authorize(t, p)
	dir := profileDir(t)
	db := ledger(t, dir, c.evaluator.Anchor().Audience)
	c.enroll(t, db)
	s := Snapshot{preview: p}
	_, ticket, err := s.admit(t.Context(), db, c.evaluator, c.author, c.propose(t, p, 1))
	if err != nil || ticket == nil {
		t.Fatal("admission", err)
	}
	a, err := ticket.consume(t.Context(), c.evaluator, p.Environment)
	if err != nil {
		t.Fatal(err)
	}
	return a, c, dir
}

func TestBootAuthorityWatch(t *testing.T) {
	for _, mode := range []string{"grant-expiry", "head-expiry", "rollback", "rotation", "corrupt-head", "closed", "cancel", "busy"} {
		t.Run(mode, func(t *testing.T) {
			a, c, dir := bootWatchFixture(t)
			parent, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			ctx, finish, err := a.watchBootAuthority(parent)
			if err != nil {
				t.Fatal(err)
			}
			defer finish()
			want := policy.ErrStale
			switch mode {
			case "grant-expiry":
				c.clock.Advance(60 * time.Second)
			case "head-expiry":
				c.clock.Advance(120 * time.Second)
			case "rollback":
				c.clock.Advance(-time.Second)
			case "rotation":
				c.rotate(a.db, c.evaluator)
			case "closed":
				if err := a.db.Close(); err != nil {
					t.Fatal(err)
				}
				want = ErrEnvironment
			case "cancel":
				cancel()
				want = context.Canceled
			case "corrupt-head", "busy":
				other, err := sql.Open("sqlite", filepath.Join(dir, "node.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				other.SetMaxOpenConns(1)
				if mode == "busy" {
					if _, err := other.ExecContext(parent, "BEGIN IMMEDIATE"); err != nil {
						t.Fatal(err)
					}
					want = ErrEnvironment
				} else if _, err := other.ExecContext(parent, "UPDATE build_authority SET signed_head=zeroblob(16)"); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-ctx.Done():
				if !errors.Is(context.Cause(ctx), want) {
					t.Fatal("unexpected revocation", context.Cause(ctx))
				}
			case <-time.After(time.Second):
				t.Fatal("continued under invalid authority")
			}
			if err := finish(); !errors.Is(err, want) {
				t.Fatal("accepted invalid authority", err)
			}
			if err := finish(); !errors.Is(err, want) {
				t.Fatal("missed terminal error", err)
			}
		})
	}
}

func TestBootAuthorityStartAndFinalCheck(t *testing.T) {
	for _, mode := range []string{"stale-start", "valid", "success", "refuse"} {
		t.Run(mode, func(t *testing.T) {
			a, c, _ := bootWatchFixture(t)
			if mode == "stale-start" {
				c.clock.Advance(60 * time.Second)
			}
			ctx, finish, err := a.watchBootAuthority(t.Context())
			if mode == "stale-start" {
				if err != policy.ErrStale || ctx != nil || finish != nil {
					t.Fatal("started under expired grant")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer finish()
			if mode == "valid" {
				c.clock.Advance(59 * time.Second)
				select {
				case <-ctx.Done():
					t.Fatal("cut short an unexpired grant")
				case <-time.After(2 * bootAuthorityInterval):
				}
				if err := finish(); err != nil || ctx.Err() == nil {
					t.Fatal("healthy watch not joined", err)
				}
				return
			}
			cmd, console := bootCommand(t, mode)
			core, err := runBoot(ctx, cmd, console, 8)
			if mode == "success" && (err != nil || core == nil) || mode == "refuse" && (err != vmimage.ErrGuest || console.Refusal() != "sdk-missing") {
				t.Fatal("synthetic response", err)
			}
			c.clock.Advance(60 * time.Second)
			if err := finish(); err != policy.ErrStale {
				t.Fatal("accepted result after final expiration", err)
			}
		})
	}
}

func TestBootAuthorityReapsActiveChild(t *testing.T) {
	a, c, _ := bootWatchFixture(t)
	parent, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	ctx, finish, err := a.watchBootAuthority(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	cmd, console := bootCommand(t, "cancel")
	done := make(chan error, 1)
	go func() {
		core, err := runBoot(ctx, cmd, console, 8)
		if core != nil {
			t.Error("released partial output")
		}
		done <- err
	}()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("child did not start")
		case <-tick.C:
		}
		if _, err := os.Stat(filepath.Join(cmd.Dir, "ready")); err == nil {
			break
		}
	}
	c.clock.Advance(60 * time.Second)
	select {
	case err := <-done:
		if err != context.Canceled || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL ||
			console.Fresh() || console.Refusal() != "" {
			t.Fatal("expired child not stopped and reaped", err)
		}
	case <-parent.Done():
		t.Fatal("child did not stop")
	}
	if err := finish(); err != policy.ErrStale {
		t.Fatal("lost expiry", err)
	}
}
