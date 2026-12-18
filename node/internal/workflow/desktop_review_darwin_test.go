//go:build darwin && cgo && integration

package workflow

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
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage"
)

// Accept only a staged workspace build, verified by the same inventory
// and signature checks as the Mac package tests. Never use an installation.
func reviewBundle(t *testing.T, root string, env []string) string {
	t.Helper()
	app := os.Getenv("BUNKER_TEST_REVIEW_APP")
	pattern := regexp.MustCompile("^" + regexp.QuoteMeta(root) + `/\.build/mac-app/run-[A-Za-z0-9_-]{8}/out/Bunker-darwin-arm64/Bunker\.app$`)
	if !pattern.MatchString(app) {
		t.Fatal("BUNKER_TEST_REVIEW_APP must name a local staged Mac build")
	}
	canonical, err := filepath.EvalSymlinks(app)
	if err != nil || canonical != app {
		t.Fatal("noncanonical bundle path")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c",
		`import sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()/"tests"/"desktop"))
from package_smoke import check_local_build
check_local_build(Path(sys.argv[1]))`, app)
	cmd.Dir, cmd.Env = root, env
	if err := cmd.Run(); err != nil {
		t.Fatal("staged Mac package verification failed", err)
	}
	return app
}

// Sign two public decisions over the reviewed reference component using a
// disposable owner. This exercises the local release history only.
func (n *liveNode) reviewReleases(t *testing.T) [2]release.Pin {
	t.Helper()
	ctx := t.Context()
	raw, err := os.ReadFile(filepath.Join(n.root, "paper-index.yaml"))
	check(t, err)
	plan, err := manifest.ParseYAML(raw)
	check(t, err)
	component, err := os.ReadFile(filepath.Join(n.reviewBin, "paper-index.component.wasm"))
	check(t, err)
	digest, err := os.ReadFile(filepath.Join(n.root, "sdk/rust/paper-index/component.sha256"))
	check(t, err)
	if fmt.Sprintf("%x", sha256.Sum256(component)) != strings.TrimSpace(string(digest)) || plan.Network.Alias != "research" {
		t.Fatal("unexpected local component or public network")
	}
	lock, err := profile.OpenExisting(n.f.dir)
	check(t, err)
	defer lock.Close()
	db, err := storage.OpenExisting(ctx, n.f.dir)
	check(t, err)
	defer db.Close()
	now := time.Now()
	review := release.Review{Owner: n.f.enroll.Owner, Agent: sha256.Sum256([]byte("desktop review agent")), Issued: now.Unix(), Expires: now.Add(5 * time.Minute).Unix()}
	var pins [2]release.Pin
	for i := range pins {
		review.Generation = uint64(i + 1)
		review.Evidence = sha256.Sum256([]byte{byte(i + 1)})
		body, err := release.ForReview(ctx, plan, review, component)
		check(t, err)
		pins[i] = release.Pin{Network: plan.Network.Alias, Agent: review.Agent, Owner: review.Owner, Generation: review.Generation, Digest: sha256.Sum256(body)}
		verified, err := release.Verify(ctx, plan, pins[i], seal(t, n.f.owner, body), now)
		check(t, err)
		check(t, db.AuthorizeRelease(ctx, verified))
		review.Previous = pins[i].Digest
	}
	check(t, db.RevokeRelease(ctx, pins[1]))
	check(t, db.Shutdown(ctx))
	return pins
}

func (n *liveNode) expectReview(t *testing.T, pins [2]release.Pin) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.binary("bunker"), "node-review", "--profile", n.f.dir)
	cmd.Env = []string{}
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	raw, err := cmd.Output()
	if err != nil || diagnostics.Len() != 0 {
		t.Fatal("node-review command failed or emitted unexpected diagnostics", err)
	}
	releaseEvent := func(p release.Pin, kind string) any {
		return map[string]any{"network": p.Network, "agent": hex.EncodeToString(p.Agent[:]), "kind": kind,
			"generation": strconv.FormatUint(p.Generation, 10), "digest": hex.EncodeToString(p.Digest[:])}
	}
	grant := func(binding string) any {
		return map[string]any{"binding": binding, "state": "current", "expires": strconv.FormatInt(n.f.expiry, 10)}
	}
	expected := map[string]any{
		"profile": fmt.Sprintf("%x", sha256.Sum256([]byte(n.f.dir))), "generation": n.generation,
		"network_enabled": false, "connections": 0.0, "rejected": "0", "failed": "0",
		"paper_enabled": false, "strikes": 0.0, "quarantined": 0.0, "agents": 1.0,
		"pending": 1.0, "queued": 1.0, "uncertain": 0.0, "completed": 0.0,
		"releases": []any{releaseEvent(pins[1], "revoked"), releaseEvent(pins[1], "approved"), releaseEvent(pins[0], "approved")},
		"grants":   []any{grant(Email), grant(Model), grant(Repository)},
	}
	// Require exact public fields and one compact JSON line. A second
	// spelling or a duplicate key must not hide an extra private field.
	compact, err := json.Marshal(expected)
	check(t, err)
	var got map[string]any
	if len(raw) != len(compact)+1 || raw[len(raw)-1] != '\n' || json.Unmarshal(raw, &got) != nil || !reflect.DeepEqual(got, expected) {
		t.Fatal("node-review did not match the exact public projection")
	}
}

func TestDesktopReview(t *testing.T) {
	root, err := filepath.Abs("../../..")
	check(t, err)
	f := newFixture(t)
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + f.dir, "TMPDIR=" + f.dir}
	app := reviewBundle(t, root, env)
	n := &liveNode{f: f, root: root, reviewBin: filepath.Join(app, "Contents/Resources/bin")}
	pins := n.reviewReleases(t)
	n.start(t)
	defer n.exit(t, false)
	mail, model := f.call(t, 1, 1), f.call(t, 0, 2)
	n.want(t, "submit", mail, f.signed(t, mail), Pending, "")
	n.want(t, "submit", model, f.signed(t, model), Queued, "")
	n.expectReview(t, pins)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "tests/desktop/agent_review.mjs", app, f.dir, n.generation)
	cmd.Dir, cmd.Env = root, env
	cmd.WaitDelay = 2 * time.Second
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	out, err := cmd.Output()
	for _, data := range [][]byte{out, diagnostics.Bytes()} {
		for _, marker := range []string{privateMarker, hex.EncodeToString([]byte(privateMarker)), hex.EncodeToString(f.enroll.Subject[:]), hex.EncodeToString(f.enroll.Owner[:])} {
			if bytes.Contains(data, []byte(marker)) {
				t.Fatal("desktop test output exposed a private workflow field")
			}
		}
	}
	if err != nil {
		if phase := regexp.MustCompile(`(?m)^AGENT_FAILURE ([a-z]{3,15})$`).FindSubmatch(out); len(phase) == 2 {
			t.Log("renderer check stopped at", string(phase[1]))
		}
		t.Fatal("packaged review window check failed", err)
	}
	screen := regexp.MustCompile("^" + regexp.QuoteMeta(root) + `/\.build/mac-app/screen-[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+\.png)?$`)
	for _, line := range strings.Split(string(out), "\n") {
		path, ok := strings.CutPrefix(line, "AGENT_SCREEN ")
		if !ok {
			continue
		}
		canonical, err := filepath.EvalSymlinks(path)
		if !screen.MatchString(path) || err != nil || canonical != path {
			t.Fatal("invalid desktop capture path")
		}
		t.Log(line)
	}
	n.expectReview(t, pins)
}
