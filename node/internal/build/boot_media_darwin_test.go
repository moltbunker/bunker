package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/buildinput"
	"bunker.local/node/internal/policy"
)

// Only corruption tests may split measurement from execution to alter
// detached bytes. The controller admits media through Ticket.runHVF.
func (t Ticket) takeBoot(ctx context.Context, current *policy.Evaluator, env Environment, m bootMedia) (measuredBoot, error) {
	s, err := t.consume(ctx, current, env)
	if err != nil {
		return measuredBoot{}, err
	}
	return s.measureBoot(ctx, m)
}

func (m measuredBoot) run(parent context.Context, host bootHost) (*completedBoot, string, error) {
	p, err := m.claim(parent)
	if err != nil {
		return nil, "", err
	}
	return p.admission.runReserved(parent, host, func(context.Context) (measuredBoot, *bootPermit, error) {
		return m, p, nil
	})
}

// Header bytes only. No test below runs the staged host image.
func hostFixture() []byte {
	data := make([]byte, 32)
	binary.LittleEndian.PutUint32(data, macho.Magic64)
	binary.LittleEndian.PutUint32(data[4:], uint32(macho.CpuArm64))
	binary.LittleEndian.PutUint32(data[12:], uint32(macho.TypeExec))
	return data
}

func TestBootMediaRejectsPinnedBaseOverlap(t *testing.T) {
	ctx := t.Context()
	cacheDir := cache(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	kernel, host := []byte("kernel fixture"), hostFixture()
	media := bootMedia{kernelPath: write("kernel", kernel), hostPath: write("host", host),
		kernel: sha256.Sum256(kernel), host: sha256.Sum256(host)}
	for _, root := range []string{"source", "crates"} {
		t.Run(root, func(t *testing.T) {
			// Keep every required record and insert a seventh entry before
			// the trailer. The extra directory overlaps the public payload.
			base := fixtureBase([]byte("abc"), nil, 0)
			second := bytes.Index(base, []byte("proc\x00")) - 110
			trailer := bytes.Index(base, []byte("TRAILER!!!\x00")) - 110
			extra := renameBasePath(t, base[:second], "dev", root)
			copy(extra[6:14], "00000007")
			copy(base[trailer+6:trailer+14], "00000008")
			raw := bytes.Join([][]byte{base[:trailer], extra, base[trailer:]}, nil)
			m := media
			m.basePath, m.base = write(root, raw), sha256.Sum256(raw)
			plan, env, src := project(t)
			image, err := m.commitment()
			if err != nil {
				t.Fatal(err)
			}
			env.Image = image
			frozen, err := Freeze(ctx, plan, env, src, cacheDir)
			if err != nil {
				t.Fatal(err)
			}
			c := authorize(t, frozen.Preview())
			db := ledger(t, profileDir(t), c.evaluator.Anchor().Audience)
			c.enroll(t, db)
			_, ticket, err := frozen.admit(ctx, db, c.evaluator, c.author, c.propose(t, frozen.Preview(), 1))
			if err != nil || ticket == nil {
				t.Fatal("admission", err)
			}
			if root == "crates" {
				// This second failure would return ErrInput if the controller
				// tried to build a payload before checking the base.
				ticket.state.snapshot.files[6].Data[0] ^= 1
			}
			boot, err := ticket.takeBoot(ctx, c.evaluator, env, m)
			if err != ErrEnvironment || boot.permit != nil || boot.base != nil || boot.payload != nil || boot.kernel != nil || boot.host != nil {
				t.Fatal("invalid base reached handoff", err)
			}
			if _, err := ticket.takeBoot(ctx, c.evaluator, env, m); err != ErrConsumed {
				t.Fatal("invalid base left a reusable ticket", err)
			}
		})
	}
}

// Exercise image admission using small non-executable byte sequences. The
// HVF suite separately checks the actual guest and boot command.
func TestBootMediaBoundToSingleAttempt(t *testing.T) {
	ctx := t.Context()
	cacheDir := cache(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	kernel, base := []byte("kernel fixture"), fixtureBase([]byte("init fixture"), nil, 0)
	media := bootMedia{kernelPath: filepath.Join(dir, "kernel"), basePath: filepath.Join(dir, "base"), hostPath: filepath.Join(dir, "host"),
		kernel: sha256.Sum256(kernel), base: sha256.Sum256(base), host: sha256.Sum256(hostFixture())}
	plan, env, src := project(t)
	env.Image, err = media.commitment()
	if err != nil {
		t.Fatal(err)
	}
	frozen, err := Freeze(ctx, plan, env, src, cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"valid", "changed-kernel", "changed-base", "changed-host", "swap-pins", "substitute-pin", "substitute-host-pin",
		"tamper-host", "tamper-kernel", "tamper-base", "tamper-payload", "tamper-budget", "cancel", "concurrent-cancel"} {
		t.Run(mode, func(t *testing.T) {
			c := authorize(t, frozen.Preview())
			db := ledger(t, profileDir(t), c.evaluator.Anchor().Audience)
			c.enroll(t, db)
			_, ticket, err := frozen.admit(ctx, db, c.evaluator, c.author, c.propose(t, frozen.Preview(), 1))
			if err != nil || ticket == nil {
				t.Fatal("admission", err)
			}
			m := media
			write := func(path string, data []byte) {
				t.Helper()
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(m.kernelPath, kernel)
			write(m.basePath, base)
			write(m.hostPath, hostFixture())
			switch mode {
			case "changed-kernel":
				write(m.kernelPath, []byte("other"))
			case "changed-base":
				write(m.basePath, []byte("BASE"))
			case "changed-host", "substitute-host-pin":
				host := hostFixture()
				host[30]++
				write(m.hostPath, host)
				if mode == "substitute-host-pin" {
					m.host = sha256.Sum256(host)
				}
			case "swap-pins":
				m.kernel, m.base = m.base, m.kernel
			case "substitute-pin":
				m.base = sha256.Sum256([]byte("BASE"))
				write(m.basePath, []byte("BASE"))
			}
			boot, err := ticket.takeBoot(ctx, c.evaluator, env, m)
			switch mode {
			case "tamper-host", "tamper-kernel", "tamper-base", "tamper-payload", "tamper-budget", "cancel", "concurrent-cancel":
				if err != nil {
					t.Fatal(err)
				}
				root := testBootRoot(t)
				host := testBootHost(t, root, false)
				active, cancel := context.WithCancel(ctx)
				defer cancel()
				want := ErrEnvironment
				switch mode {
				case "tamper-host":
					boot.host[len(boot.host)-1] ^= 1
				case "tamper-kernel":
					boot.kernel[0] ^= 1
				case "tamper-base":
					boot.base[0] ^= 1
				case "tamper-payload":
					boot.payload[0] ^= 1
				case "tamper-budget":
					boot.preview.Budget.WallSeconds--
				case "cancel", "concurrent-cancel":
					cancel()
					want = context.Canceled
				}
				run := func(b measuredBoot) error {
					r, refusal, err := b.run(active, host)
					if r != nil || refusal != "" {
						t.Error("failed launch exposed output")
					}
					return err
				}
				if mode == "concurrent-cancel" {
					done := make(chan error, 2)
					for range 2 {
						go func() { done <- run(boot) }()
					}
					first, second := <-done, <-done
					if first == ErrConsumed {
						first, second = second, first
					}
					if first != want || second != ErrConsumed {
						t.Fatal("not a single use permit", first, second)
					}
				} else if err := run(boot); err != want {
					t.Fatal("launch accepted", err)
				}
				if err := run(boot); err != ErrConsumed {
					t.Fatal("reused failed launch", err)
				}
				if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
					t.Fatal("leaked boot directory")
				}
			case "valid":
				write(m.kernelPath, []byte("replaced"))
				write(m.basePath, []byte("also replaced"))
				write(m.hostPath, []byte("replaced host"))
				if err != nil || !bytes.Equal(boot.host, hostFixture()) || !bytes.Equal(boot.kernel, kernel) || !bytes.Equal(boot.base, base) || len(boot.payload) == 0 {
					t.Fatal("mutable boot", err)
				}
			default:
				if !errors.Is(err, ErrEnvironment) || boot.payload != nil || boot.kernel != nil || boot.base != nil || boot.host != nil {
					t.Fatal("unreviewed environment", err)
				}
			}
			if _, err = ticket.takeBoot(ctx, c.evaluator, env, media); !errors.Is(err, ErrConsumed) {
				t.Fatal("reused permit", err)
			}
		})
	}
}

// Use synthetic media, recipe and crate contents. This checks the signed
// admission, durable attempts and real supervisor handoff without invoking
// a compiler or requiring a VM. The decoder only sees the child test frame.
func TestSupervisedRebuild(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0400); err != nil {
			t.Fatal(err)
		}
		return path
	}
	base := fixtureBase([]byte("init fixture"), nil, 0)
	media := bootMedia{kernelPath: write("kernel", []byte("kernel")), basePath: write("base", base), hostPath: write("host", hostFixture()),
		kernel: sha256.Sum256([]byte("kernel")), base: sha256.Sum256(base), host: sha256.Sum256(hostFixture())}
	plan, env, src := project(t)
	env.Image, err = media.commitment()
	if err != nil {
		t.Fatal(err)
	}
	_, pins, size, err := freezeSource(t.Context(), src)
	if err != nil {
		t.Fatal(err)
	}
	revision, err := paperRevision(pins)
	if err != nil {
		t.Fatal(err)
	}
	p := Preview{
		Network: plan.Network.Alias, Plan: policy.Digest{1}, Revision: revision,
		Limit: 2, Budget: Budget{OutputBytes: 16}, Environment: env,
		Binding: policy.Binding{
			Scope: policy.Scope{Binding: "build", Operation: policy.Build, Class: policy.Public,
				Resource: policy.Digest{3}, Destination: policy.Digest{4}},
			Phases: policy.Plan | policy.Admission | policy.Invocation, Maximum: policy.Limits{InputBytes: size},
		},
	}
	s := Snapshot{preview: p, files: src}
	for i := range 34 {
		s.archives = append(s.archives, buildinput.Archive{Name: fmt.Sprintf("fixture-%d.1.0.crate", i), Data: []byte{1}})
	}
	for _, mode := range []string{"match", "diverge", "reversed", "incomplete", "changed-recipe", "expired", "revoked", "stale-launch", "changed-attempt"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			c := authorize(t, p)
			db := ledger(t, profileDir(t), c.evaluator.Anchor().Audience)
			c.enroll(t, db)
			var pair [2]*completedBoot
			for i := range pair {
				_, ticket, err := s.admit(ctx, db, c.evaluator, c.author, c.propose(t, p, byte(i+1)))
				if err != nil || ticket == nil {
					t.Fatal("admission", err)
				}
				m, err := ticket.takeBoot(ctx, c.evaluator, env, media)
				if err != nil {
					t.Fatal(err)
				}
				child := "success"
				if i == 1 && mode == "diverge" {
					child = "oversize-core" // nine bytes within this recipe's limit
				}
				cmd, console := bootCommand(t, child)
				copyOfM := m
				if mode == "stale-launch" {
					c.rotate(db, c.evaluator)
				}
				if mode == "changed-attempt" {
					m.attempt.Ordinal++
				}
				// Test-only synthetic responses exercise the low-level supervisor.
				// The production measured launcher accepts no command or console.
				permit, err := m.claim(ctx)
				if err == nil {
					var frame *vmimage.Result
					frame, err = runBoot(ctx, cmd, console, p.Budget.OutputBytes)
					if err == nil {
						pair[i] = &completedBoot{admission: permit.admission, frame: frame}
					}
				}
				if _, _, retry := copyOfM.run(ctx, bootHost{}); !errors.Is(retry, ErrConsumed) {
					t.Fatal("copied launch accepted", retry)
				}
				if mode == "stale-launch" || mode == "changed-attempt" {
					if err == nil || pair[i] != nil || cmd.Process != nil {
						t.Fatal("unapproved launch")
					}
					return
				}
				if err != nil || pair[i] == nil || console.Fresh() {
					t.Fatal("supervised child", err)
				}
			}
			a, b := pair[0], pair[1]
			switch mode {
			case "reversed":
				a, b = b, a
			case "incomplete":
				b = nil
			case "changed-recipe":
				b.admission.snapshot.preview.Environment.Toolchain[0] ^= 1
			case "expired":
				c.clock.Advance(60 * time.Second)
			case "revoked":
				c.rotate(db, c.evaluator)
			}
			core, err := matchRebuild(ctx, a, b)
			if mode == "match" {
				if err != nil || string(core) != sampleBootCore {
					t.Fatal("supervised pair", err)
				}
			} else if core != nil || err == nil {
				t.Fatal("invalid rebuild")
			}
			if core, err := matchRebuild(ctx, pair[0], pair[1]); core != nil || !errors.Is(err, vmimage.ErrMismatch) {
				t.Fatal("completed boot reused", err)
			}
		})
	}
}
