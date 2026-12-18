package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/buildinfo"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime/paper"
)

func activationCLI(ctx context.Context, in io.Reader, args []string) ([]byte, error) {
	root := buildinfo.Command("bunker", "")
	root.AddCommand(verifyActivationCommand())
	root.SetArgs(append([]string{"verify-activation"}, args...))
	root.SetIn(in)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	err := root.ExecuteContext(ctx)
	return out.Bytes(), err
}

// Independent public wire encoding with disposable test keys. There is no
// component file, probe transcript or live worker behind this schedule.
func activationFixture(t *testing.T, offset time.Duration) ([]string, [3][]byte, map[string]any) {
	t.Helper()
	return activationScheduleFixture(t, offset, time.Time{})
}

func activationScheduleFixture(t *testing.T, offset time.Duration, handover time.Time) ([]string, [3][]byte, map[string]any) {
	t.Helper()
	yaml, err := os.ReadFile("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := manifest.ParseYAML(yaml)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	canonical := func(body any) []byte {
		t.Helper()
		b, err := records.Canonical(body)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	commit := func(s string) [32]byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatal("invalid fixture digest")
		}
		return [32]byte(b)
	}
	key := func(n byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
	}
	public := func(n byte) [32]byte { return [32]byte(key(n).Public().(ed25519.PublicKey)) }
	approval := func(raw []byte) []byte {
		t.Helper()
		signed, err := records.Seal(key(1), raw)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(hex.EncodeToString(signed) + "\n")
	}
	now := time.Now().Add(offset)
	issued, expires := now.Unix()-300, now.Unix()+600
	start, end := now.Add(-time.Minute).UnixMilli(), now.Add(time.Minute).UnixMilli()
	plan := sha256.Sum256(normalized)
	owner, agent := public(1), sha256.Sum256([]byte("activation CLI agent"))
	const generation = uint64(9007199254740993)
	releaseBody := canonical(map[int]any{
		1: "bunker/public-release", 2: 1, 3: p.Network.Alias, 4: owner, 5: agent, 6: generation,
		7: [32]byte{1}, 8: plan, 9: [32]byte{2}, 10: commit(paper.ComponentSHA256), 11: peer.RetentionComponentSize,
		12: [][32]byte{commit("8be9f5f16a0c1232495667e9983430b19cc3ea56b0b9172aa22f8f2ba8aac658"),
			commit("9b698ee10303e93f249a2de63aff4e33a7e95c1ed8eedb4823c7989f80648a26")},
		13: commit("65c9fd960ee021839410dd1ee57d3eb95ac871484fcb3bac636e61e27f77fd67"),
		14: commit("f9923512e57fc561b6c830cf74fdf3177b01416732f2532d6785f08e2108cc1e"),
		15: p.Name, 16: p.Network.Protocol, 17: p.Network.PublicRoutes, 18: p.Service.Limits, 19: issued, 20: expires,
	})
	releaseID := sha256.Sum256(releaseBody)
	const deployment = "dep-0123456789abcdef0123456789abcdef"
	version, count := 1, 3
	if !handover.IsZero() {
		version, count = 2, 4
	}
	members := make([]routing.Member, count)
	for i := range members {
		slot := peer.LeaseSlot{
			Network: p.Network.Alias, Provider: public(byte(i + 2)), Requester: public(2), Agent: agent,
			Release: releaseID, Deployment: deployment, Job: fmt.Sprintf("job-%d", i), ID: fmt.Sprintf("lease-%d", i),
			Slot: uint32(i + 1), Generation: generation, StartsMS: issued * 1000, EndsMS: expires * 1000,
			Limits: p.Service.Limits, WorkerMemoryBytes: 512 << 20, StorageBytes: peer.RetentionComponentSize,
			TrafficBytesPerSecond: 1 << 20, Privacy: "public", Cancellation: peer.ReleaseRule,
		}
		if version == 2 && i == 0 {
			slot.EndsMS = handover.UnixMilli()
		}
		if i == 3 {
			slot.Slot, slot.StartsMS = 1, handover.UnixMilli()
		}
		members[i] = routing.Member{Slot: slot, Receipt: sha256.Sum256([]byte(slot.ID)), Endpoint: sha256.Sum256(slot.Provider[:])}
	}
	schedule := map[int]any{
		1: "bunker/paper-activation", 2: version, 3: p.Network.Alias, 4: owner, 5: agent, 6: generation,
		7: releaseID, 8: plan, 9: deployment, 10: members, 11: start, 12: end,
	}
	digest := sha256.Sum256(canonical(schedule))
	signedBody := canonical(map[int]any{1: "bunker/paper-launch-approval", 2: version, 3: schedule, 4: digest, 5: [32]byte{3}})
	input := [3][]byte{yaml, approval(releaseBody), approval(signedBody)}
	var args []string
	dir := t.TempDir()
	for i, name := range []string{"manifest", "release", "activation"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, input[i], 0600); err != nil {
			t.Fatal(err)
		}
		args = append(args, path)
	}
	id := func(x [32]byte) string { return hex.EncodeToString(x[:]) }
	n := strconv.FormatUint(generation, 10)
	args = append(args, "--network", "research", "--owner", id(owner), "--agent", id(agent), "--generation", n, "--release", id(releaseID), "--activation", id(digest))
	want := map[string]any{"network": "research", "owner": id(owner), "agent": id(agent), "generation": n,
		"release_sha256": id(releaseID), "activation_sha256": id(digest), "signature_verified": true, "member_count": float64(count), "expires_ms": strconv.FormatInt(end, 10)}
	return args, input, want
}

func TestVerifyActivationHandover(t *testing.T) {
	startPaperNode(t)
	providers := func(seeds ...byte) []any {
		keys := make([]any, len(seeds))
		for i, seed := range seeds {
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
			keys[i] = hex.EncodeToString(key.Public().(ed25519.PublicKey))
		}
		return keys
	}
	for _, tt := range []struct {
		cut      time.Duration
		eligible []any
	}{
		{30 * time.Second, providers(2, 3, 4)},
		{0, providers(3, 4)},
		{-30 * time.Second, providers(3, 4, 5)},
	} {
		cut := time.Now().Add(tt.cut)
		args, _, want := activationScheduleFixture(t, 0, cut)
		rejectActivation(t, args, nil)
		out, err := activationCLI(t.Context(), nil, append(args, "--clock-error-ms", "5000"))
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		want["eligible_providers"] = tt.eligible
		want["prefetch_sources"] = providers(3, 4)
		want["clock_error_ms"] = "5000"
		want["handover_ms"] = strconv.FormatInt(cut.UnixMilli(), 10)
		if !reflect.DeepEqual(got, want) {
			t.Fatal("unexpected verified handover fields", tt.cut)
		}
	}
}

func TestVerifyActivationRequiresMatchingClockOptIn(t *testing.T) {
	startPaperNode(t)
	v1, _, _ := activationFixture(t, 0)
	rejectActivation(t, append(v1, "--clock-error-ms", "1"), nil)
	v2, _, _ := activationScheduleFixture(t, 0, time.Now())
	for _, bad := range []string{"", "0", "01", "-1", "+1", "1.1", "86400001", "18446744073709551615", "86400000", privateMarker} {
		rejectActivation(t, append(slices.Clone(v2), "--clock-error-ms", bad), nil)
	}
	rejectActivation(t, append(v2, "--clock-error-ms", "1", "--clock-error-ms", "2"), nil)
}

func TestVerifyActivationOfflineInputsAndClaims(t *testing.T) {
	startPaperNode(t)
	args, input, want := activationFixture(t, 0)
	for i := -1; i < len(input); i++ {
		call := slices.Clone(args)
		var stdin io.Reader
		if i >= 0 {
			call[i] = "-"
			stdin = bytes.NewReader(bytes.TrimSuffix(input[i], []byte{'\n'}))
		}
		out, err := activationCLI(t.Context(), stdin, call)
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if json.Unmarshal(out, &got) != nil || !maps.Equal(got, want) {
			t.Fatal("unexpected verified fields or additional claims")
		}
	}
}

func rejectActivation(t *testing.T, args []string, data []byte) {
	t.Helper()
	out, err := activationCLI(t.Context(), bytes.NewReader(data), args)
	if err == nil || len(out) != 0 || strings.Contains(err.Error(), privateMarker) {
		t.Fatal("invalid activation accepted or input disclosed")
	}
}

func TestVerifyActivationRequiresIndependentPinsAndCurrentWindow(t *testing.T) {
	startPaperNode(t)
	args, _, _ := activationFixture(t, 0)
	for i := 3; i < len(args); i += 2 {
		rejectActivation(t, slices.Delete(slices.Clone(args), i, i+2), nil)
		rejectActivation(t, append(slices.Clone(args), args[i:i+2]...), nil)
		for _, bad := range []string{"", privateMarker, strings.Repeat("a", 64), strings.Repeat("0", 64), strings.ToUpper(args[i+1]), "1"} {
			if bad == args[i+1] {
				continue
			}
			call := slices.Clone(args)
			call[i+1] = bad
			rejectActivation(t, call, nil)
		}
	}
	for _, bad := range []string{"0", "09007199254740993", "+9007199254740993", "9223372036854775808"} {
		call := slices.Clone(args)
		call[slices.Index(call, "--generation")+1] = bad
		rejectActivation(t, call, nil)
	}
	swapped := slices.Clone(args)
	swapped[1], swapped[2] = swapped[2], swapped[1]
	rejectActivation(t, swapped, nil)
	rejectActivation(t, append(slices.Clone(args), "--"+privateMarker), nil)
	rejectActivation(t, append(slices.Clone(args), privateMarker), nil)
	for _, offset := range []time.Duration{-time.Hour, -2 * time.Minute, 2 * time.Minute} {
		shifted, _, _ := activationFixture(t, offset)
		rejectActivation(t, shifted, nil)
	}
}

func TestVerifyActivationRejectsCorruptOrUnboundedInputs(t *testing.T) {
	startPaperNode(t)
	args, input, _ := activationFixture(t, 0)
	for i, limit := range []int{manifest.MaxBytes, 2*release.MaxEnvelope + 1, 2*routing.MaxEnvelope + 1} {
		call := slices.Clone(args)
		call[i] = "-"
		rejectActivation(t, call, []byte(privateMarker))
		rejectActivation(t, call, make([]byte, limit+1))
		if i == 0 {
			rejectActivation(t, call, bytes.Replace(input[i], []byte("duration_seconds: 28800"), []byte("duration_seconds: 28000"), 1))
		} else {
			corrupt := bytes.Clone(input[i])
			pos := len(corrupt) - 2
			if corrupt[pos] == '0' {
				corrupt[pos] = '1'
			} else {
				corrupt[pos] = '0'
			}
			rejectActivation(t, call, corrupt)
			rejectActivation(t, call, bytes.ToUpper(input[i]))
			rejectActivation(t, call, append(bytes.Clone(input[i]), '\n'))
		}
		call[(i+1)%3] = "-"
		rejectActivation(t, call, input[i])
		dir := t.TempDir()
		link := filepath.Join(dir, "alias")
		if err := os.Symlink(args[i], link); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{link, dir, filepath.Join(dir, privateMarker)} {
			call = slices.Clone(args)
			call[i] = bad
			rejectActivation(t, call, nil)
		}
	}
}

func TestVerifyActivationCanceledDuringInput(t *testing.T) {
	args, _, _ := activationFixture(t, 0)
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
		out, err := activationCLI(ctx, reader, call)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || len(out) != 0 {
			t.Fatal("stdin cancellation produced success or waited past deadline", err)
		}
	}
}
