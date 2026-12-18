package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestLaunchArguments(t *testing.T) {
	for _, name := range []string{"prepare-launch", "commit-launch"} {
		args := []string{name, "--profile", t.TempDir(), "--deployment", "dep-" + strings.Repeat("a", 32), "--selection", strings.Repeat("b", 64)}
		var input []string
		if name == "commit-launch" {
			args = append(args, "--activation", strings.Repeat("c", 64))
			input = []string{"-"}
			controlFailure(t, t.Context(), nil, errArguments, args...)
		}
		reject := func(call []string) {
			t.Helper()
			controlFailure(t, t.Context(), strings.NewReader(privateMarker), errArguments, append(call, input...)...)
		}
		for i := 1; i < len(args); i += 2 {
			reject(slices.Delete(slices.Clone(args), i, i+2))
			reject(append(slices.Clone(args), args[i:i+2]...))
		}
		for i := 4; i < len(args); i += 2 {
			for _, bad := range []string{"", strings.Repeat("A", 64), strings.Repeat("0", 64), strings.Repeat("a", 63), privateMarker} {
				call := slices.Clone(args)
				call[i] = bad
				reject(call)
			}
		}
		for _, bad := range [][]string{{privateMarker}, {"--timeout=16s"}, {"--timeout=0s"}, {"--timeout=1s", "--timeout=2s"}, {"--activation", privateMarker}} {
			reject(append(slices.Clone(args), bad...))
		}
		reject(append(slices.Clone(args), "--standby", "--standby"))
		reject(append(slices.Clone(args), "--standby=false"))
		reject(append(slices.Clone(args), "--handover-ms", "1"))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		controlFailure(t, ctx, nil, context.Canceled, append(slices.Clone(args), input...)...)
		controlFailure(t, ctx, nil, context.Canceled, append(append(slices.Clone(args), "--standby"), input...)...)
		if name != "commit-launch" {
			continue
		}
		args[8] = args[6]
		reject(slices.Clone(args))
		args[8] = strings.Repeat("c", 64)
		for _, bad := range []string{"", privateMarker, "ab", "AB", strings.Repeat("a", routing.MaxEnvelope*2+2)} {
			controlFailure(t, t.Context(), strings.NewReader(bad), errInput, append(slices.Clone(args), "-")...)
		}
		controlFailure(t, t.Context(), nil, errInput, append(slices.Clone(args), t.TempDir())...)
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		defer writer.Close()
		controlFailure(t, t.Context(), reader, context.DeadlineExceeded, append(slices.Clone(args), "--timeout=50ms", "-")...)
	}
}

type launchClient struct {
	placementClient
	prepared  *pb.PrepareLaunchResponse
	committed *pb.CommitLaunchResponse
}

func (c *launchClient) PrepareLaunch(_ context.Context, req *pb.PrepareLaunchRequest, _ ...grpc.CallOption) (*pb.PrepareLaunchResponse, error) {
	if c.calls != 1 || req.Generation != c.snapshot.Generation || req.Header.RequestId != "prepare" || rpc.CheckRequest(req) != nil {
		return nil, errors.New("incorrect request sequence")
	}
	c.calls++
	return c.prepared, c.err
}

func (c *launchClient) CommitLaunch(_ context.Context, req *pb.CommitLaunchRequest, _ ...grpc.CallOption) (*pb.CommitLaunchResponse, error) {
	if c.calls != 1 || req.Generation != c.snapshot.Generation || req.Header.RequestId != "commit" || rpc.CheckRequest(req) != nil {
		return nil, errors.New("incorrect request sequence")
	}
	c.calls++
	return c.committed, c.err
}

func launchHeader(id string) *pb.Header {
	return &pb.Header{Major: rpc.Major, Profile: "lab", RequestId: id}
}

func launchTransport() *launchClient {
	return &launchClient{placementClient: placementClient{snapshot: &pb.Status{Major: rpc.Major, Profile: "lab", Generation: 1<<53 + 1, State: pb.Status_STATE_READY, Capabilities: 511}}}
}

func TestPrepareLaunchRejectUnverifiedPacket(t *testing.T) {
	req := &pb.PrepareLaunchRequest{Header: launchHeader("prepare"), DeploymentId: "dep-" + strings.Repeat("a", 32), SelectionSha256: bytes.Repeat([]byte{7}, 32)}
	for _, change := range []string{"not-ready", "unsigned", "mismatch", "unavailable", "canceled"} {
		c := launchTransport()
		c.prepared = &pb.PrepareLaunchResponse{RequestId: req.Header.RequestId, Generation: c.snapshot.Generation,
			DeploymentId: req.DeploymentId, SelectionSha256: req.SelectionSha256, ActivationSha256: bytes.Repeat([]byte{8}, 32), Packet: []byte(privateMarker)}
		wantCalls := 2
		switch change {
		case "not-ready":
			c.snapshot.State = pb.Status_STATE_DRAINING
			wantCalls = 1
		case "mismatch":
			c.prepared.Generation--
		case "unavailable":
			c.err = status.Error(codes.Unavailable, privateMarker)
		case "canceled":
			c.err = context.Canceled
		}
		var out bytes.Buffer
		err := submitPrepareLaunch(t.Context(), c, launchHeader("status"), req, json.NewEncoder(&out))
		if err == nil || out.Len() != 0 || c.calls != wantCalls || strings.Contains(err.Error(), privateMarker) {
			t.Fatal("returned unverified packet or retried", change)
		}
	}
}

// Use a real owner signature from the independent offline verification
// fixture. The transport is substituted, so this cannot establish readiness.
func commitFixture(t *testing.T) *pb.CommitLaunchRequest {
	t.Helper()
	args, inputs, pins := activationFixture(t, 0)
	known := releasePins{network: "research", owner: pins["owner"].(string), agent: pins["agent"].(string),
		generation: pins["generation"].(string), digest: pins["release_sha256"].(string)}
	pin, ok := known.parse()
	var activation [32]byte
	if !ok || !decodePin(pins["activation_sha256"].(string), &activation) {
		t.Fatal("bad fixture")
	}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	files, text, err := paperReleaseInput(cmd, args[:3], pin, 2*routing.MaxEnvelope+1)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := manifest.ParseYAML(files.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	v, err := release.Verify(t.Context(), plan, pin, files.Approval, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := identity.DecodeApproval(text)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := routing.Recover(t.Context(), v, activation, raw, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var selected [3]routing.SelectionMember
	for i, m := range grant.Members() {
		selected[i] = routing.SelectionMember{Slot: m.Slot, Endpoint: m.Endpoint}
	}
	deployment := selected[0].Slot.Deployment
	selection, err := routing.SelectPlacement(v, deployment, selected)
	if err != nil {
		t.Fatal(err)
	}
	o := controlOptions{activation: hex.EncodeToString(activation[:]), placement: placementOptions{deployment: deployment}}
	cmd.SetIn(bytes.NewReader(inputs[2]))
	for _, path := range []string{"-", args[2]} {
		req, err := o.loadCommit(t.Context(), cmd, path, selection)
		if err != nil || !bytes.Equal(req.ActivationApproval, raw) {
			t.Fatal("approval changed", err)
		}
	}
	wrong := selection
	wrong[0]++
	if _, err := o.loadCommit(t.Context(), cmd, args[2], wrong); err != errInput {
		t.Fatal("selection mismatch")
	}
	req, err := o.loadCommit(t.Context(), cmd, args[2], selection)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = launchHeader("commit")
	return req
}

func TestCommitLaunchSignedInputAndResult(t *testing.T) {
	req := commitFixture(t)
	digest := sha256.Sum256(req.ActivationApproval)
	fixture := func() *launchClient {
		c := launchTransport()
		c.committed = &pb.CommitLaunchResponse{RequestId: req.Header.RequestId, Generation: c.snapshot.Generation, DeploymentId: req.DeploymentId,
			SelectionSha256: bytes.Clone(req.SelectionSha256), ActivationSha256: bytes.Clone(req.ActivationSha256), ApprovalSha256: bytes.Clone(digest[:])}
		return c
	}
	var out bytes.Buffer
	run := func(c *launchClient) error {
		out.Reset()
		return submitCommitLaunch(t.Context(), c, launchHeader("status"), req, json.NewEncoder(&out))
	}
	c := fixture()
	err := run(c)
	want := fmt.Sprintf("{\"deployment_id\":%q,\"selection_sha256\":\"%x\",\"activation_sha256\":\"%x\",\"generation\":\"%d\",\"approval_sha256\":\"%x\"}\n",
		req.DeploymentId, req.SelectionSha256, req.ActivationSha256, c.snapshot.Generation, digest)
	if err != nil || out.String() != want || c.calls != 2 {
		t.Fatal("wrong output or precision", err)
	}
	for _, change := range []func(*launchClient){
		func(c *launchClient) { c.committed = nil },
		func(c *launchClient) { c.committed.RequestId = privateMarker },
		func(c *launchClient) { c.committed.Generation-- },
		func(c *launchClient) { c.committed.ActivationSha256[0]++ },
		func(c *launchClient) { c.committed.ApprovalSha256[0]++ },
		func(c *launchClient) { c.err = context.DeadlineExceeded },
		func(c *launchClient) { c.err = status.Error(codes.Aborted, privateMarker) },
	} {
		c := fixture()
		change(c)
		err := run(c)
		if err == nil || out.Len() != 0 || c.calls != 2 || strings.Contains(err.Error(), privateMarker) || !strings.Contains(err.Error(), "same deployment") {
			t.Fatal("missing recovery guidance, exposed result or retried")
		}
	}
	req.ActivationApproval[len(req.ActivationApproval)-1] ^= 1
	c = fixture()
	if err := run(c); err != errInput || out.Len() != 0 || c.calls != 1 {
		t.Fatal("submitted tampered signature")
	}
}
