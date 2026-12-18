package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/buildinfo"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
)

func releaseCLI(ctx context.Context, in io.Reader, args []string) ([]byte, error) {
	root := buildinfo.Command("bunker", "")
	root.AddCommand(verifyReleaseCommand())
	root.SetArgs(append([]string{"verify-release"}, args...))
	root.SetIn(in)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	err := root.ExecuteContext(ctx)
	return out.Bytes(), err
}

func releaseFixture(t *testing.T, expiry int64) ([]string, [3][]byte, map[string]any) {
	t.Helper()
	yaml, err := os.ReadFile("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := manifest.ParseYAML(yaml)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := plan.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("synthetic release CLI owner"))
	key := ed25519.NewKeyFromSeed(seed[:])
	review := release.Review{
		Owner: [32]byte(key.Public().(ed25519.PublicKey)), Agent: sha256.Sum256([]byte("agent")),
		Evidence: sha256.Sum256([]byte("evidence commitment")), Previous: sha256.Sum256([]byte("previous")),
		Generation: 9007199254740993, Issued: expiry - 1200, Expires: expiry,
	}
	// Deliberately only test integrity here. A component header and multiple chunks
	// cannot establish a working guest or build provenance.
	component := make([]byte, 2*artifacts.ChunkSize+(256<<10)+3)
	copy(component, "\x00asm\x0d\x00\x01\x00")
	payload, err := release.ForReview(t.Context(), plan, review, component)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := records.Seal(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	input := [3][]byte{yaml, []byte(hex.EncodeToString(envelope) + "\n"), component}
	dir := t.TempDir()
	var args []string
	for i, name := range []string{"manifest", "approval", "component"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, input[i], 0600); err != nil {
			t.Fatal(err)
		}
		args = append(args, path)
	}
	id := func(value [32]byte) string { return hex.EncodeToString(value[:]) }
	n := strconv.FormatUint(review.Generation, 10)
	digest := id(sha256.Sum256(payload))
	args = append(args, "--network", "research", "--owner", id(review.Owner), "--agent", id(review.Agent),
		"--generation", n, "--release", digest)
	want := map[string]any{
		"network": "research", "owner": id(review.Owner), "agent": id(review.Agent), "generation": n,
		"release_sha256": digest, "plan_sha256": id(sha256.Sum256(normalized)),
		"component_sha256": id(sha256.Sum256(component)), "evidence_sha256": id(review.Evidence),
		"expires_at_unix":    strconv.FormatInt(expiry, 10),
		"signature_verified": true, "profile_verified": true, "content_verified": true,
	}
	return args, input, want
}

func TestVerifyReleaseFilesOrSingleStdin(t *testing.T) {
	startPaperNode(t)
	args, input, want := releaseFixture(t, time.Now().Unix()+600)
	for i := -1; i < len(input); i++ {
		call := slices.Clone(args)
		var stdin io.Reader
		if i >= 0 {
			call[i] = "-"
			stdin = bytes.NewReader(input[i])
		}
		out, err := releaseCLI(t.Context(), stdin, call)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if json.Unmarshal(out, &got) != nil || !maps.Equal(got, want) {
			t.Fatal("incorrect offline verification result or unsupported verification claim")
		}
	}
}

func TestVerifyReleaseRejectsUntrustedOrAmbiguousPins(t *testing.T) {
	startPaperNode(t)
	args, _, _ := releaseFixture(t, time.Now().Unix()+600)
	reject := func(call []string) {
		t.Helper()
		if out, err := releaseCLI(t.Context(), nil, call); err == nil || len(out) != 0 || strings.Contains(err.Error(), privateMarker) {
			t.Fatal("accepted ambiguous arguments or disclosed input")
		}
	}
	for i := 3; i < len(args); i += 2 {
		reject(slices.Delete(slices.Clone(args), i, i+2))
		reject(append(slices.Clone(args), args[i:i+2]...))
		for _, bad := range []string{"", privateMarker, strings.Repeat("a", 64), strings.ToUpper(args[i+1]), "1"} {
			if bad == args[i+1] {
				continue
			}
			call := slices.Clone(args)
			call[i+1] = bad
			reject(call)
		}
	}
	for _, bad := range []string{"0", "09007199254740993", "+9007199254740993", "9223372036854775808"} {
		call := slices.Clone(args)
		call[slices.Index(call, "--generation")+1] = bad
		reject(call)
	}
	reject(append(slices.Clone(args), "--"+privateMarker))
	reject(append(slices.Clone(args), privateMarker))
	expired, _, _ := releaseFixture(t, time.Now().Unix()-10)
	reject(expired)
}

func TestVerifyReleaseRejectsCorruptOrUnboundedInputs(t *testing.T) {
	startPaperNode(t)
	args, input, _ := releaseFixture(t, time.Now().Unix()+600)
	reject := func(call []string, data []byte) {
		t.Helper()
		if out, err := releaseCLI(t.Context(), bytes.NewReader(data), call); err == nil || len(out) != 0 || strings.Contains(err.Error(), privateMarker) {
			t.Fatal("accepted corrupt release or disclosed input")
		}
	}
	for i, limit := range []int{manifest.MaxBytes, 2*release.MaxEnvelope + 1, release.MaxComponent} {
		call := slices.Clone(args)
		call[i] = "-"
		reject(call, []byte(privateMarker))
		reject(call, make([]byte, limit+1))
		corrupt := bytes.Clone(input[i])
		switch i {
		case 0:
			corrupt = bytes.Replace(corrupt, []byte("duration_seconds: 28800"), []byte("duration_seconds: 28000"), 1)
		case 1:
			last := len(corrupt) - 2 // Final signature nibble before LF.
			if corrupt[last] == '0' {
				corrupt[last] = '1'
			} else {
				corrupt[last] = '0'
			}
			reject(call, bytes.ToUpper(input[i]))
		case 2:
			corrupt[len(corrupt)-1] ^= 1
		}
		reject(call, corrupt)
		call[(i+1)%3] = "-"
		reject(call, input[i])
		link := filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(args[i], link); err != nil {
			t.Fatal(err)
		}
		call = slices.Clone(args)
		call[i] = link
		reject(call, nil)
	}
}

func TestVerifyReleaseCanceledWhileWaitingForInput(t *testing.T) {
	args, _, _ := releaseFixture(t, time.Now().Unix()+600)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	for i := range 3 {
		call := slices.Clone(args)
		call[i] = "-"
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
		out, err := releaseCLI(ctx, reader, call)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || len(out) != 0 {
			t.Fatal("input wait outlived cancellation or emitted success")
		}
	}
}
