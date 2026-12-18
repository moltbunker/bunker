//go:build integration && darwin && cgo

package leases

import (
	"bunker.local/node/internal/testkit"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
)

func TestMain(m *testing.M) {
	runtime.MaybeEnterLauncher()
	os.Exit(m.Run())
}

func privateDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(d, 0700) != nil {
		t.Fatal("private directory", err)
	}
	return d
}

func local(t *testing.T, name string) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("../../../..", name))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func loadLocal(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(local(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func localImage(t *testing.T, name string) (string, [32]byte) {
	t.Helper()
	path := filepath.Join(privateDir(t), name)
	if err := os.WriteFile(path, loadLocal(t, "target/debug/"+name), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime", path)
	cmd.Env = []string{}
	if err := cmd.Run(); err != nil {
		t.Fatal("sign private executable", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, sha256.Sum256(data)
}

type fixtureRelease struct {
	pin                 release.Pin
	plan                manifest.Plan
	envelope, component []byte
	planApproval        []byte
	approvalID          string
	parent              *fixtureRelease
	retire              func(success bool) []byte
	renew               func() (fixtureRelease, approveSchedule)
	successor           func(fixtureRelease, []byte) (fixtureRelease, approveSchedule)
}

// Each restart gets the complete signed ancestry, oldest first.
func (f fixtureRelease) history(t *testing.T) (genesis, path string) {
	t.Helper()
	var approvals []string
	for p := f.parent; p != nil; p = p.parent {
		genesis = hex.EncodeToString(p.pin.Digest[:])
		approvals = append(approvals, hex.EncodeToString(p.envelope))
	}
	if genesis == "" || uint64(len(approvals))+1 != f.pin.Generation {
		t.Fatal("incomplete signed ancestry")
	}
	slices.Reverse(approvals)
	return genesis, stageFile(t, filepath.Join(privateDir(t), "history.hex"), []byte(strings.Join(approvals, "\n")+"\n"), 0600)
}

func (f fixtureRelease) verify(t *testing.T) release.Verified {
	t.Helper()
	v, err := release.Verify(t.Context(), f.plan, f.pin, f.envelope, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func signedFixture(t *testing.T) fixtureRelease {
	t.Helper()
	f, _, closeOwner := fixtureWithOwner(t, false)
	closeOwner()
	return f
}

type approveSchedule func(success bool, schedule [32]byte, packet []byte) []byte

// Only the test driver can invoke the isolated authority. The trusted local
// component exercises release verification without asserting a source rebuild.
func fixtureWithOwner(t *testing.T, successor bool) (fixtureRelease, approveSchedule, func()) {
	t.Helper()
	dir := privateDir(t)
	secret := []byte(rand.Text() + "\n")
	closeOwner := func() { clear(secret) }
	t.Cleanup(closeOwner)
	vault := filepath.Join(dir, "fixture.vault")
	run := func(success bool, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, local(t, "target/debug/bunker-authority"), args...)
		cmd.Dir, cmd.Env, cmd.Stdin = dir, []string{}, bytes.NewReader(secret)
		out, err := cmd.Output()
		if (err == nil) != success || ctx.Err() != nil || (!success && len(out) > 0) || bytes.Contains(out, bytes.TrimSpace(secret)) {
			t.Fatalf("unexpected owner outcome for %s: %v", args[0], err)
		}
		return out
	}
	pub := strings.TrimSuffix(string(run(true, "init", vault)), "\n")
	plan, err := manifest.ParseYAML(loadLocal(t, "paper-index.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := plan.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expires := now.Add(10 * time.Minute).Unix()
	planDigest := sha256.Sum256(canonical)
	approval, err := identity.DecodeApproval(run(true, "approve-plan", vault, pub, plan.Network.Alias,
		hex.EncodeToString(planDigest[:]), strconv.FormatInt(expires, 10)))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := identity.PinOwner(plan.Network.Alias, pub)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := owner.VerifyPlan(t.Context(), plan, approval, time.Now()); err != nil || got != planDigest {
		t.Fatal("plan approval", err)
	}
	const file = "target/paper-index.component.wasm"
	const expected = "9f7651f28bb3e00ba5853c558673c6e534d615560690e1c47d557c60fb9523eb"
	data := loadLocal(t, file)
	if fmt.Sprintf("%x", sha256.Sum256(data)) != expected {
		t.Fatal("trusted component changed")
	}
	review := release.Review{Agent: sha256.Sum256([]byte("fixture agent")), Generation: 1,
		Evidence: sha256.Sum256([]byte("local reference fixture only: " + expected)), Issued: now.Unix(), Expires: expires}
	if n, err := hex.Decode(review.Owner[:], []byte(pub)); err != nil || n != 32 {
		t.Fatal("owner pin")
	}
	raw, err := release.ForReview(t.Context(), plan, review, data)
	if err != nil {
		t.Fatal(err)
	}
	pin := release.Pin{Network: plan.Network.Alias, Owner: review.Owner, Agent: review.Agent, Generation: 1, Digest: sha256.Sum256(raw)}
	digest, payload := hex.EncodeToString(pin.Digest[:]), hex.EncodeToString(raw)
	run(false, "approve-release", vault, pub, pin.Network, digest, digest, payload)
	run(false, "approve-release", vault, pub, pin.Network, expected, expected, payload)
	run(false, "approve-release", vault, pub, "other", digest, expected, payload)
	text := run(true, "approve-release", vault, pub, pin.Network, digest, expected, payload)
	envelope, err := identity.DecodeApproval(text)
	if err != nil {
		t.Fatal(err)
	}
	f := fixtureRelease{pin: pin, plan: plan, envelope: envelope, component: data,
		planApproval: approval, approvalID: fmt.Sprintf("%x", sha256.Sum256(approval))}
	if v := f.verify(t); v.CheckContent(data) != nil || v.Evidence() != review.Evidence || v.PlanDigest() != planDigest {
		t.Fatal("release mismatch")
	}

	node := testkit.PaperNode(t, local(t, ".build/bin/bunkerd"))
	for _, gen := range []string{"1", "2"} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), "--node", node, "verify-release",
			"--network", pin.Network, "--owner", pub, "--agent", hex.EncodeToString(pin.Agent[:]),
			"--generation", gen, "--release", digest, local(t, "paper-index.yaml"), "-", local(t, file))
		cmd.Dir, cmd.Env, cmd.Stdin = dir, []string{}, bytes.NewReader(text)
		out, err := cmd.Output()
		if ctx.Err() != nil {
			cancel()
			t.Fatal(ctx.Err())
		}
		cancel()
		if gen != "1" {
			if err == nil || len(out) != 0 {
				t.Fatal("stale CLI pin")
			}
			continue
		}
		var result map[string]any
		if err != nil || json.Unmarshal(out, &result) != nil || result["release_sha256"] != digest || result["component_sha256"] != expected ||
			result["signature_verified"] != true || result["profile_verified"] != true || result["content_verified"] != true {
			t.Fatal("CLI verification", err)
		}
	}
	if successor {
		// Generation one is reviewed and never deployed. A new reader
		// must check that signed predecessor without activating it.
		parent := f
		review.Generation, review.Previous = 2, pin.Digest
		body, err := release.ForReview(t.Context(), plan, review, data)
		if err != nil {
			t.Fatal(err)
		}
		pin.Generation, pin.Digest = review.Generation, sha256.Sum256(body)
		digest = hex.EncodeToString(pin.Digest[:])
		signed := run(true, "approve-release", vault, pub, pin.Network, digest, expected, hex.EncodeToString(body))
		f.envelope, err = identity.DecodeApproval(signed)
		if err != nil {
			t.Fatal(err)
		}
		f.pin, f.parent = pin, &parent
		if f.verify(t).Previous() != parent.pin.Digest {
			t.Fatal("broken release chain")
		}
	}
	f.retire = func(success bool) []byte {
		t.Helper()
		out := run(success, "retire-release", vault, pub, pin.Network, hex.EncodeToString(pin.Agent[:]),
			strconv.FormatUint(pin.Generation, 10), digest)
		if !success {
			return nil
		}
		raw, err := identity.DecodeApproval(out)
		if err != nil || release.VerifyRetirement(pin, raw) != nil {
			t.Fatal("invalid owner retirement")
		}
		return raw
	}
	signer := func(digest string) approveSchedule {
		return func(success bool, schedule [32]byte, packet []byte) []byte {
			t.Helper()
			out := run(success, "approve-activation", vault, pub, pin.Network, digest, hex.EncodeToString(schedule[:]), hex.EncodeToString(packet))
			if !success {
				return nil
			}
			raw, err := identity.DecodeApproval(out)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
	}
	f.successor = func(prior fixtureRelease, data []byte) (fixtureRelease, approveSchedule) {
		t.Helper()
		hash := sha256.Sum256(data)
		if !paper.QualifiedComponent(hash, uint32(len(data))) {
			t.Fatal("only pinned local components can be signed")
		}
		expected := hex.EncodeToString(hash[:])
		next := review
		next.Generation, next.Previous, next.Issued = prior.pin.Generation+1, prior.pin.Digest, time.Now().Unix()
		next.Evidence = sha256.Sum256([]byte("local reference fixture only: " + expected))
		body, err := release.ForReview(t.Context(), plan, next, data)
		if err != nil {
			t.Fatal("review successor", err)
		}
		g := fixtureRelease{pin: prior.pin, plan: plan, component: data, parent: &prior, successor: f.successor}
		g.pin.Generation, g.pin.Digest = next.Generation, sha256.Sum256(body)
		d := hex.EncodeToString(g.pin.Digest[:])
		g.envelope, err = identity.DecodeApproval(run(true, "approve-release", vault, pub, pin.Network, d, expected, hex.EncodeToString(body)))
		if err != nil || g.verify(t).Previous() != prior.pin.Digest {
			t.Fatal("sign successor", err)
		}
		g.planApproval, err = identity.DecodeApproval(run(true, "approve-plan", vault, pub, pin.Network, hex.EncodeToString(planDigest[:]), strconv.FormatInt(expires-int64(next.Generation-pin.Generation), 10)))
		if err != nil {
			t.Fatal("renew plan approval", err)
		}
		g.approvalID = fmt.Sprintf("%x", sha256.Sum256(g.planApproval))
		return g, signer(d)
	}
	f.renew = func() (fixtureRelease, approveSchedule) { return f.successor(f, data) }
	return f, signer(digest), closeOwner
}

func TestOwnerToCLI(t *testing.T) { signedFixture(t) }
