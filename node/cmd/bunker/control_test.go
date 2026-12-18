package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/buildinfo"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const privateMarker = "private-test-marker"

func controlFailure(t *testing.T, ctx context.Context, in io.Reader, want error, args ...string) {
	t.Helper()
	cmd := buildinfo.Command("bunker", "")
	addControl(cmd)
	cmd.SetArgs(args)
	cmd.SetIn(in)
	var log bytes.Buffer
	cmd.SetOut(&log)
	cmd.SetErr(&log)
	err := cmd.ExecuteContext(ctx)
	if err == nil || (want != nil && !errors.Is(err, want)) {
		t.Fatalf("%s returned unexpected error category", args[0])
	}
	if log.Len() != 0 || strings.Contains(err.Error(), privateMarker) {
		t.Fatalf("%s exposed input", args[0])
	}
}

func TestControlArguments(t *testing.T) {
	dir := t.TempDir()
	digest := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"provider-status", privateMarker}, {"provider-status", "--profile", dir},
		{"provider-status", "--activity"}, {"provider-status", "--timeout", "0s"},
		{"node-review", privateMarker}, {"node-review", "--profile", dir},
		{"node-review", "--activity"}, {"node-review", "--timeout", "0s"},
		{"status", privateMarker}, {"status", "--timeout=" + privateMarker},
		{"status", "--" + privateMarker}, {"status", "--timeout", "0s"},
		{"status", "--timeout", "61s"}, {"stop", "--timeout=-1ns"},
		{"plan"}, {"approve", "-", "-"}, {"approve", "missing"}, {"drain", "unexpected"},
		{"inspect"}, {"inspect", "dep-" + strings.Repeat("A", 32)}, {"cancel", privateMarker},
		{"cancel", "dep-" + strings.Repeat("a", 31)}, {"deploy"}, {"deploy", "--id", "intent-1"},
		{"deploy", "--id", "bad/id", "--approval", digest, "--digest", digest},
		{"deploy", "--id", strings.Repeat("x", 129), "--approval", digest, "--digest", digest},
		{"deploy", "--id", "intent-1", "--digest", digest},
		{"deploy", "--id", "intent-1", "--approval", digest},
		{"deploy", "--id", "intent-1", "--approval", digest, "--digest", strings.ToUpper(digest)},
		{"deploy", "--id", "intent-1", "--approval", digest, "--digest", strings.Repeat("0", 64)},
		{"deploy", "--id", "intent-1", "--approval", privateMarker, "--digest", digest},
		{"watch", "--after-cursor", "1"}, {"watch", "--generation", "0x01"},
		{"watch", "--generation", "01"}, {"watch", "--generation", "-1"},
		{"watch", "--after-cursor", "18446744073709551616", "--generation", "1"},
		{"watch", "--generation", "1", "--after-cursor", "1.5"},
	} {
		controlFailure(t, t.Context(), strings.NewReader(""), errArguments, append(args, "--profile", dir)...)
	}
	for _, args := range [][]string{
		{"status"}, {"watch", "--profile", privateMarker}, {"stop", "--profile", "/"},
		{"drain", "--profile", dir + "/../" + privateMarker},
	} {
		controlFailure(t, t.Context(), strings.NewReader(""), errArguments, args...)
	}
	if n, ok := decimalCounter("18446744073709551615"); !ok || n != ^uint64(0) {
		t.Fatal("lost uint64 counter precision")
	}
}

func TestControlInputAndCancellation(t *testing.T) {
	dir := t.TempDir()
	for _, text := range []string{"", privateMarker, strings.Repeat("a", manifest.MaxBytes+1)} {
		controlFailure(t, t.Context(), strings.NewReader(text), errInput, "plan", "--profile", dir, "-")
	}
	controlFailure(t, t.Context(), strings.NewReader(privateMarker), errInput, "approve", "--profile", dir, "../../../paper-index.yaml", "-")
	controlFailure(t, t.Context(), strings.NewReader(strings.Repeat("ab", maxApprovalBytes+1)), errInput, "approve", "--profile", dir, "../../../paper-index.yaml", "-")
	controlFailure(t, t.Context(), nil, errInput, "plan", "--profile", dir, filepath.Join(dir, privateMarker))
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	controlFailure(t, canceled, nil, context.Canceled, "status", "--profile", dir)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	// Leave stdin open with no data. A timeout must not require EOF.
	start := time.Now()
	controlFailure(t, t.Context(), reader, context.DeadlineExceeded, "plan", "--timeout", "25ms", "--profile", dir, "-")
	if time.Since(start) > time.Second {
		t.Fatal("unbounded stdin wait")
	}
}

func TestControlApprovalProjection(t *testing.T) {
	raw := []byte(privateMarker)
	id := sha256.Sum256(raw)
	digest := sha256.Sum256([]byte("synthetic digest"))
	plan := controlPlan{authorization: raw, preview: manifest.Preview{Digest: hex.EncodeToString(digest[:])}}
	approval := &pb.Approval{ApprovalId: hex.EncodeToString(id[:]), PlanSha256: digest[:], ExpiresAtUnix: 9007199254740993}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	if err := plan.writeApproval(enc, approval); err != nil {
		t.Fatal(err)
	}
	var fields map[string]string
	if json.Unmarshal(out.Bytes(), &fields) != nil || len(fields) != 3 ||
		fields["approval_id"] != approval.ApprovalId || fields["plan_sha256"] != plan.preview.Digest ||
		fields["expires_at_unix"] != "9007199254740993" || strings.Contains(out.String(), privateMarker) {
		t.Fatal("invalid approval projection")
	}
	out.Reset()
	approval.PlanSha256 = id[:]
	if !errors.Is(plan.writeApproval(enc, approval), errReply) {
		t.Fatal("accepted approval for the wrong plan")
	}
	approval.PlanSha256 = digest[:]
	approval.ApprovalId = strings.Repeat("a", 64)
	if !errors.Is(plan.writeApproval(enc, approval), errReply) || out.Len() != 0 {
		t.Fatal("accepted an unrelated approval ID")
	}
}

func TestControlPlanAgreement(t *testing.T) {
	cmd := &cobra.Command{}
	plan, err := loadControlPlan(t.Context(), cmd, []string{"../../../paper-index.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	form, err := os.ReadFile("../../../tests/fixtures/plan.json")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := hex.DecodeString(plan.preview.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.checkResponse(&pb.PlanResponse{PlanSha256: digest, NormalizedJson: form}); err != nil {
		t.Fatal(err)
	}
	altered := bytes.Replace(form, []byte("10000000"), []byte("9007199254740993"), 1)
	for _, reply := range []*pb.PlanResponse{
		nil, {}, {PlanSha256: make([]byte, 32), NormalizedJson: form},
		{PlanSha256: digest, NormalizedJson: altered}, {PlanSha256: digest, NormalizedJson: []byte(privateMarker)},
	} {
		if !errors.Is(plan.checkResponse(reply), errReply) {
			t.Fatal("accepted inconsistent remote plan")
		}
	}
}

func TestControlSnapshot(t *testing.T) {
	data, err := os.ReadFile("../../../tests/fixtures/control-status.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot pb.Status
	if err := rpc.DecodeControl(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile("../../../tests/fixtures/control-status.json")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	if writeStatus(enc, "lab", &snapshot) != nil || !bytes.Equal(bytes.TrimSpace(out.Bytes()), bytes.TrimSpace(expected)) {
		t.Fatal("status projection changed")
	}
	out.Reset()
	if !errors.Is(writeStatus(enc, "wrong", &snapshot), errReply) {
		t.Fatal("wrong profile")
	}
	snapshot.State = pb.Status_State(42)
	if !errors.Is(writeStatus(enc, "lab", &snapshot), errReply) || out.Len() != 0 {
		t.Fatal("unknown state")
	}
}

func TestControlDeploymentProjection(t *testing.T) {
	id := "dep-" + strings.Repeat("1", 32)
	digest := bytes.Repeat([]byte{0xab}, 32)
	d := &pb.Deployment{DeploymentId: id, PlanSha256: digest, Revision: 9007199254740993, Phase: "pending"}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	if err := writeDeployment(enc, d); err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if json.Unmarshal(out.Bytes(), &result) != nil || result["revision"] != "9007199254740993" ||
		result["plan_sha256"] != strings.Repeat("ab", 32) || result["phase"] != "pending" || result["deployment_id"] != id {
		t.Fatal("lossy deployment projection")
	}
	out.Reset()
	d.ReleaseSha256 = []byte{}
	if !errors.Is(writeDeployment(enc, d), errReply) {
		t.Fatal("accepted unexpected release")
	}
	d.ReleaseSha256 = nil
	d.Phase = privateMarker
	if !errors.Is(writeDeployment(enc, d), errReply) || out.Len() != 0 {
		t.Fatal("accepted unknown phase")
	}
}

func TestControlErrorRedaction(t *testing.T) {
	for _, code := range []codes.Code{codes.Unknown, codes.PermissionDenied, codes.AlreadyExists, codes.InvalidArgument,
		codes.Aborted, codes.DeadlineExceeded, codes.NotFound, codes.Canceled, codes.FailedPrecondition, codes.ResourceExhausted, codes.Unavailable} {
		err := controlError(status.Error(code, privateMarker))
		if err == nil || strings.Contains(err.Error(), privateMarker) {
			t.Fatalf("exposed %s description", code)
		}
	}
	controlFailure(t, t.Context(), nil, nil, "status", "--profile", filepath.Join(t.TempDir(), privateMarker))
}
