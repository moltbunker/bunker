//go:build darwin && arm64 && cgo && builder_vm && integration

package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/identity/workload"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/testkit"
)

// qualifyFixture prepares a disposable controller, a signed review and the
// media folder for the separately built CLI. place writes the tool files
// through save and returns their inventory. run reports stdout and stderr of
// one command. more holds the local settings of qualify-build.
func qualifyFixture(t *testing.T, ctx context.Context, place func(save func(name string, data []byte) string) []byte) (run func(command string, extra ...string) (string, string), more []string, workspace, output string) {
	t.Helper()
	root, err := filepath.Abs("../../..")
	paperFixtureOK(t, err)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	paperFixtureOK(t, err)
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(name)
		paperFixtureOK(t, err)
		return data
	}
	save := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		paperFixtureOK(t, os.MkdirAll(filepath.Dir(path), 0700))
		paperFixtureOK(t, os.WriteFile(path, data, 0600))
		return path
	}
	init := fixtureBinary(t, dir, "init", "../../../runtime/builder/guest", "files.go", "main_linux.go", "revision.go", "vendor.go")
	base := fixtureBase(init, nil, 0)
	boot := fixtureMedia(t, base)
	media := filepath.Join(dir, "media")
	save("media/kernel", read(boot.kernelPath))
	save("media/"+hvfExecutable, read(boot.hostPath))
	save("media/base.cpio", base)
	inventory := place(save)
	var files []vmimage.ToolFile
	for line := range strings.Lines(string(inventory)) {
		field := strings.Fields(line)
		pin, err := hex.DecodeString(field[0])
		paperFixtureOK(t, err)
		size, err := strconv.ParseInt(field[1], 10, 64)
		paperFixtureOK(t, err)
		files = append(files, vmimage.ToolFile{Name: field[3], Digest: [32]byte(pin), Bytes: size, Executable: field[2] == "x"})
	}
	save("media/tools.list", inventory)
	validator := save("controller/paper/bunker-validator", read("../../../target/debug/bunker-validator"))
	sign := exec.CommandContext(ctx, "/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", "--options", "runtime", validator)
	sign.Env = []string{}
	paperFixtureOK(t, sign.Run())
	paperFixtureOK(t, os.Chmod(validator, 0500))
	save("controller/node.toml", []byte("version = 1\n[limits]\nmax_jobs = 1\nmemory_bytes = 4294967296\nstorage_bytes = 536870912\n"))
	plan, env, sources := project(t)
	env.Packer = sha256.Sum256(read(validator))
	env.Harness = env.Packer
	env.Image, env.Toolchain, err = ReviewCompilerMedia(ctx, media, boot.kernel, boot.base, boot.host, files)
	paperFixtureOK(t, err)
	frozen, err := Freeze(ctx, plan, env, sources, cache(t))
	paperFixtureOK(t, err)
	owner, key := testKey(t)
	audience, _ := testKey(t)
	id := workload.AgentID{17}
	agent, err := workload.NewAgent("research", id)
	paperFixtureOK(t, err)
	defer agent.Close()
	pins := PaperPins{Owner: owner, Audience: audience, Generation: 1, Author: Author{id, policy.Key(agent.Public())}}
	now := time.Now()
	clock := testkit.NewClock(now)
	review, err := frozen.NewPaperReview(pins, now.Unix()-1, now.Unix()+600, now)
	paperFixtureOK(t, err)
	packet, err := review.Propose(ctx, agent, paperGrant(t, review, key), clock)
	paperFixtureOK(t, err)
	proposal := save("proposal.hex", []byte(hex.EncodeToString(packet)))
	p, err := profile.OpenExisting(filepath.Join(dir, "controller"))
	paperFixtureOK(t, err)
	db := ledger(t, p.Dir(), audience)
	paperFixtureOK(t, db.Shutdown(ctx))
	paperFixtureOK(t, p.Close())
	workspace, output = testBootRoot(t), bootSlotRoot(t)
	digest := func(a [32]byte) string { return hex.EncodeToString(a[:]) }
	args := []string{filepath.Join(root, "paper-index.yaml"), proposal, "--public-source", "--profile", p.Dir(), "--template-root", root, "--cache", cache(t),
		"--index", save("index.rs", sources[6].Data), "--lib", save("lib.rs", sources[7].Data),
		"--author", digest(pins.Author.Key), "--agent", digest(id), "--audience", digest(audience), "--owner", digest(owner),
		"--review", digest(review.Digest()), "--head", digest(review.Head()), "--builder", digest(env.Builder),
		"--image", digest(env.Image), "--toolchain", digest(env.Toolchain), "--packer", digest(env.Packer), "--harness", digest(env.Harness)}
	run = func(command string, extra ...string) (string, string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, filepath.Join(root, ".build/bin/bunker-builder"), append([]string{command}, append(args, extra...)...)...)
		cmd.Env = []string{}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		data, err := cmd.Output()
		if (err == nil) != (len(data) != 0) {
			t.Fatal(command, err, string(data), stderr.String())
		}
		return string(data), strings.TrimSpace(stderr.String())
	}
	if accepted, problem := run("accept-build-head"); !strings.Contains(accepted, digest(review.Head())) {
		t.Fatal("accept-build-head", problem)
	}
	more = []string{"--media", media, "--workspace", workspace, "--output", output, "--kernel", digest(boot.kernel), "--host", digest(boot.host), "--base", digest(boot.base), "--inventory", digest(sha256.Sum256(inventory))}
	return run, more, workspace, output
}

// One actual HVF refusal through the separately built CLI. The trusted probe
// takes the place of Cargo, checks its restrictions and always exits nonzero.
// None of these test-only files can qualify a production Rust compiler.
func TestMacBuilderQualification(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
	defer cancel()
	run, more, workspace, output := qualifyFixture(t, ctx, func(save func(string, []byte) string) []byte {
		probe := fixtureBinary(t, t.TempDir(), "probe", "../../../tests/builder", "probe_linux.go")
		var inventory bytes.Buffer
		for _, name := range []string{"opt/rust/bin/cargo", "opt/rust/bin/rustc", "opt/rust/lib/rustlib/aarch64-unknown-linux-gnu/bin/rust-lld", "opt/rust/lib/rustlib/aarch64-unknown-linux-gnu/lib/libstd-probe.rlib", "opt/rust/lib/rustlib/wasm32-unknown-unknown/lib/libstd-probe.rlib", "usr/bin/cc", "usr/bin/ld"} {
			data, mode := probe, "x"
			if strings.HasSuffix(name, ".rlib") {
				data, mode = []byte("refusal-only"), "r"
			}
			save("media/"+name, data)
			fmt.Fprintf(&inventory, "%x %d %s %s\n", sha256.Sum256(data), len(data), mode, name)
		}
		return inventory.Bytes()
	})
	for _, want := range []string{"qualification failed during candidate boot (sdk-exit-77)", "build attempt already spent. No replacement ticket was issued"} {
		if result, problem := run("qualify-build", more...); result != "" || problem != want {
			t.Fatalf("expected %q, got %q %q", want, result, problem)
		}
	}
	for _, path := range []string{workspace, output} {
		if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
			t.Fatal("unexpected staging or output after refusal", err)
		}
	}
}

// The real compiler: Rust 1.93.0 and the GNU linker from the pinned archives
// that runtime/builder/recipes/native.py lays out. Two guarded boots run the
// SDK tests, the author's tests and the Wasm build, and must give the same
// core. Both boots share this Mac, its hypervisor and the same compiler
// bytes, so a match shows repeatability here and not an independent rebuild.
func TestMacBuilderRustQualification(t *testing.T) {
	tools := os.Getenv("BUNKER_TEST_BUILDER_TOOLS")
	if tools == "" {
		t.Skip("requires the tool folder written by runtime/builder/recipes/native.py --media")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	run, more, workspace, output := qualifyFixture(t, ctx, func(save func(string, []byte) string) []byte {
		inventory, err := os.ReadFile(filepath.Join(tools, "tools.list"))
		paperFixtureOK(t, err)
		for line := range strings.Lines(string(inventory)) {
			name := strings.Fields(line)[3]
			data, err := os.ReadFile(filepath.Join(tools, name))
			paperFixtureOK(t, err)
			save("media/"+name, data)
		}
		return inventory
	})
	started := time.Now()
	result, problem := run("qualify-build", more...)
	if result == "" {
		t.Fatal("qualify-build", time.Since(started).Round(time.Second), problem)
	}
	var built struct {
		Kind      string `json:"kind"`
		Directory string `json:"directory"`
		Component string `json:"component_sha256"`
	}
	paperFixtureOK(t, json.Unmarshal([]byte(result), &built))
	component, err := os.ReadFile(filepath.Join(output, built.Directory, "component.wasm"))
	paperFixtureOK(t, err)
	if sum := sha256.Sum256(component); built.Kind != "local-unsigned" || hex.EncodeToString(sum[:]) != built.Component ||
		!bytes.HasPrefix(component, []byte("\x00asm\x0d\x00\x01\x00")) {
		t.Fatal("unexpected local result", result)
	}
	if _, err := os.Stat(filepath.Join(output, built.Directory, "validation.cbor")); err != nil {
		t.Fatal(err)
	}
	t.Logf("two boots and validation took %s, component %s, %d bytes", time.Since(started).Round(time.Second), built.Component, len(component))
	if again, problem := run("qualify-build", more...); again != "" || problem != "build attempt already spent. No replacement ticket was issued" {
		t.Fatalf("a second run got %q %q", again, problem)
	}
	if entries, err := os.ReadDir(workspace); err != nil || len(entries) != 0 {
		t.Fatal("staging left behind", err)
	}
}
