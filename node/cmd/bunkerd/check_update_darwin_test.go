//go:build integration && darwin && cgo

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime/paper"
)

func TestCheckUpdateDarwin(t *testing.T) {
	w := installPaper(t)
	validator := installProviderValidator(t, w)
	const limits = "version=1\n[limits]\nmax_jobs=4\nmemory_bytes=2147483648\nstorage_bytes=536870912\ntraffic_bytes_per_second=1048576\nshutdown_ms=5000\n"
	readerWrite(t, filepath.Join(w.dir, "node.toml"), limits)
	unchanged := watchCheckProfile(t, w.dir)
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	planPath := filepath.Join(w.root, "paper-index.yaml")
	plan, err := manifest.ParseYAML(read(planPath))
	if err != nil {
		t.Fatal(err)
	}
	reference := read(filepath.Join(w.dir, "paper", "paper-index.component.wasm"))
	// The different historical object is signed test metadata. It is never
	// installed, supplied to a worker, promoted or used to relax a binary pin.
	previous := append(bytes.Clone(reference), 0, 2, 1, 'v')
	public, owner, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(owner)
	encode := hex.EncodeToString
	now := time.Now().Unix()
	review := release.Review{Owner: [32]byte(public), Agent: sha256.Sum256([]byte("canary")), Issued: now - 120, Expires: now + 600}
	var pins, approvals []string
	for i, data := range [][]byte{reference, previous, reference} {
		review.Generation = uint64(i + 1)
		review.Evidence = sha256.Sum256([]byte{byte(i)})
		review.Issued++
		body, err := release.ForReview(t.Context(), plan, review, data)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := records.Seal(owner, body)
		if err != nil {
			t.Fatal(err)
		}
		review.Previous = sha256.Sum256(body)
		pins = append(pins, encode(review.Previous[:]))
		approvals = append(approvals, encode(raw))
	}
	dir := testDirectory(t)
	history, approval := filepath.Join(dir, "prior.hex"), filepath.Join(dir, "candidate.hex")
	readerWrite(t, history, strings.Join(approvals[:2], "\n")+"\n")
	readerWrite(t, approval, approvals[2])
	args := []string{"check-update", "--worker-sha256", w.pin, "--validator-sha256", validator,
		"--plan", planPath, "--owner", encode(public), "--agent", encode(review.Agent[:]),
		"--generation", "3", "--release", pins[2], "--release-approval", approval, "--genesis", pins[0],
		"--history", history, "--current-release", pins[1], "--rollback-to", pins[0]}
	reject := func(args []string, want string) {
		t.Helper()
		cmd := w.command(t, "bunkerd", args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		unchanged()
		var failure map[string]string
		if err == nil || len(out) != 0 || json.Unmarshal(stderr.Bytes(), &failure) != nil || failure["reason"] != want {
			t.Fatalf("expected %s, got %v %q", want, err, failure["reason"])
		}
	}
	reject(slices.Clone(args[:len(args)-2]), "update_rejected")
	bad := slices.Clone(args)
	bad[2] = strings.Repeat("cd", 32)
	reject(bad, "paper_unavailable")
	out, err := w.command(t, "bunkerd", args...).Output()
	unchanged()
	var got map[string]any
	if err != nil || json.Unmarshal(out, &got) != nil || got["change"] != "rollback" || got["activated"] != false ||
		got["current_release_sha256"] != pins[1] || got["release_sha256"] != pins[2] || got["rollback_to"] != pins[0] ||
		got["component_sha256"] != paper.ComponentSHA256 || got["generation"] != "3" || !bytes.Contains(out, []byte(`"routes_checked":["search","document"]`)) {
		t.Fatal("wrong rollback canary result", err)
	}
}
