//go:build darwin && arm64 && builder_vm

package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
)

// The host compiles only the reviewed Go init and restrictions probe.
// Keep author-controlled source inside the public VM payload.
func fixtureBinary(t *testing.T, dir, name, sourceDir string, files ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	path := filepath.Join(dir, name)
	args := []string{"build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", path}
	cmd := exec.CommandContext(ctx, "go", append(args, files...)...)
	cmd.Dir = sourceDir
	cmd.Env = append(os.Environ(), "GOFLAGS=-p=2", "GOARCH=arm64", "GOOS=linux", "CGO_ENABLED=0", "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 8<<20 || !bytes.HasPrefix(data, []byte("\x7fELF")) {
		t.Fatal("unexpected guest executable", err)
	}
	return data
}

func fixtureMedia(t *testing.T, base []byte) bootMedia {
	t.Helper()
	const path = "../../../.build/linux/debian-20250803+deb13u8-arm64"
	const expected = "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65"
	kernel, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := hex.DecodeString(expected)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(dir, "base.cpio")
	if err := os.WriteFile(basePath, base, 0400); err != nil {
		t.Fatal(err)
	}
	// The tagged fixture trusts the locally installed QEMU and libraries.
	// Freeze its bytes before signing this test's admission. A release must
	// instead have an independently reviewed operator pin.
	host, err := exec.LookPath(hvfExecutable)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(host)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || fi.Size() <= 0 || fi.Size() > maxHVFHost {
		t.Fatal("unsafe fixture VM executable")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxHVFHost+1))
	if err != nil || int64(len(data)) != fi.Size() || !arm64Host(data) {
		t.Fatal("unexpected fixture VM image")
	}
	hostPath := filepath.Join(dir, "host")
	if err := os.WriteFile(hostPath, data, 0400); err != nil {
		t.Fatal(err)
	}
	return bootMedia{kernelPath: kernel, basePath: basePath, hostPath: hostPath, kernel: [32]byte(pin), base: sha256.Sum256(base), host: sha256.Sum256(data)}
}

func bootFixture(t *testing.T, launch func(context.Context, bootHost) (*completedBoot, string, error), expected string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	host := testBootHost(t, testBootRoot(t), true)
	result, refusal, err := launch(ctx, host)
	if !errors.Is(err, vmimage.ErrGuest) || result != nil || refusal != expected {
		t.Fatalf("expected refusal %s, received %q, status %v", expected, refusal, err)
	}
	if _, _, err := launch(ctx, host); !errors.Is(err, ErrConsumed) {
		t.Fatal("refusal did not consume the measured launch")
	}
}

func TestMacBuilderRefusal(t *testing.T) {
	cacheDir := os.Getenv("BUNKER_TEST_CRATE_CACHE")
	if cacheDir == "" {
		t.Fatal("mac-builder-refusal requires the local pinned crate cache")
	}
	dir := t.TempDir()

	init := fixtureBinary(t, dir, "init", "../../../runtime/builder/guest", "files.go", "main_linux.go", "revision.go", "vendor.go")
	probe := fixtureBinary(t, dir, "probe", "../../../tests/builder", "probe_linux.go")
	base := fixtureBase(init, nil, 0)
	p, env, src := project(t)
	index := bytes.TrimSuffix(src[6].Data, []byte("\n// public author revision 2\n"))
	if fmt.Sprintf("%x", sha256.Sum256(index)) != "9e83a7a0f89b01b87d806a9cf1afcbfff0c811ac5fb025d656c7735f055b39fe" ||
		fmt.Sprintf("%x", sha256.Sum256(src[7].Data)) != "5b2b006aff933b7a1284b84eb26a87cab977cb35b05ec8543ecc7dcc2da1a98e" {
		t.Fatal("unreviewed fixture")
	}
	ctx := t.Context()
	for _, test := range []struct {
		name, reason string
		image        []byte
	}{
		{"missing-compiler", "sdk-missing", base},
		{"non-executable", "sdk-start", fixtureBase(init, probe, 0100444)},
		{"child-restrictions", "sdk-exit-77", fixtureBase(init, probe, 0100555)},
		{"changed-lock", "source", base},
		{"changed-index", "source", base},
		{"changed-lib", "source", base},
		{"changed-archive", "vendor", base},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Each independent failure uses its own profile, grant and ticket.
			env := env
			media := fixtureMedia(t, test.image)
			var err error
			env.Image, err = media.commitment()
			if err != nil {
				t.Fatal(err)
			}
			s, err := Freeze(ctx, p, env, src, cacheDir)
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprintf("%x", s.Preview().Revision) != "40603db3471bfc0dc75280825d501671e44ce7ef31d9004674c49ea74cee9e27" {
				t.Fatal("host disagrees with guest source vector")
			}
			c := authorize(t, s.Preview())
			db := ledger(t, profileDir(t), c.evaluator.Anchor().Audience)
			c.enroll(t, db)
			_, ticket, err := s.admit(ctx, db, c.evaluator, c.author, c.propose(t, s.Preview(), 1))
			if err != nil || ticket == nil {
				t.Fatal("admission", err)
			}
			if test.reason != "source" && test.reason != "vendor" {
				bootFixture(t, func(ctx context.Context, host bootHost) (*completedBoot, string, error) {
					return ticket.runHVF(ctx, c.evaluator, env, media, host)
				}, test.reason)
				return
			}
			input, err := ticket.takeBoot(ctx, c.evaluator, env, media)
			if err != nil {
				t.Fatal("handoff", err)
			}
			data := bytes.Clone(input.payload)
			var tamper []byte
			switch test.name {
			case "changed-lock":
				tamper = s.files[0].Data
			case "changed-index":
				tamper = s.files[6].Data
			case "changed-lib":
				tamper = s.files[7].Data
			case "changed-archive":
				tamper = s.archives[0].Data
			}
			if tamper != nil {
				i := bytes.Index(data, tamper)
				if i < 0 {
					t.Fatal("missing input")
				}
				data[i] ^= 1
				// For these guest refusal tests alone, deliberately pin
				// corrupted contents so the guest sees them. Ordinary handoff
				// tampering is rejected on the host before VM launch.
				input.permit.Load().payload = sha256.Sum256(data)
			}
			input.payload = data
			bootFixture(t, input.run, test.reason)
		})
	}
}
