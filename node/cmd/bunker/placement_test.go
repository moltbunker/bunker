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
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/placement"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func placementFixture(t *testing.T) ([]string, [3][]byte) {
	t.Helper()
	files, input, pins := activationFixture(t, 0)
	plan, err := manifest.ParseYAML(input[0])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := plan.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	key := func(n byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
	}
	now := time.Now()
	signed, err := records.SignPlan(key(1), "research", sha256.Sum256(raw), now.Add(15*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "plan")
	approval := []byte(hex.EncodeToString(signed) + "\n")
	if err := os.WriteFile(path, approval, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"lock-placement", files[0], path, files[1], "--profile", dir, "--deployment", "dep-" + strings.Repeat("a", 32),
		"--owner", pins["owner"].(string), "--agent", pins["agent"].(string), "--release", pins["release_sha256"].(string),
		"--release-generation", pins["generation"].(string), "--start-ms", strconv.FormatInt(now.UnixMilli(), 10),
		"--end-ms", strconv.FormatInt(now.Add(2*time.Minute).UnixMilli(), 10)}
	for i := 1; i <= 3; i++ {
		pub := key(byte(i + 1)).Public().(ed25519.PublicKey)
		member := fmt.Sprintf("job-%d,lease-%d,%s,/ip4/127.0.0.1/tcp/900%d", i, i, hex.EncodeToString(pub), i)
		if i == 2 {
			member = strings.Replace(member, ",/ip4/", ",/ip4/127.0.0.1/udp/9002/quic-v1,/ip4/", 1)
		}
		args = append(args, "--member", member)
	}
	return args, [3][]byte{input[0], approval, input[1]}
}

func TestLockPlacementArgumentFailures(t *testing.T) {
	args, _ := placementFixture(t)
	reject := func(call []string) {
		t.Helper()
		controlFailure(t, t.Context(), nil, errArguments, call...)
	}
	reject(args[:len(args)-2])
	reject(append(slices.Clone(args), args[len(args)-2:]...))
	reject(append(slices.Clone(args), "--timeout", "2s", "--timeout", "1s"))
	reject(append(slices.Clone(args), "--"+privateMarker))
	reject(append(slices.Clone(args), "--storage-bytes", "1"))
	reject(append(slices.Clone(args), privateMarker))
	for i := 4; args[i] != "--member"; i += 2 {
		reject(slices.Delete(slices.Clone(args), i, i+2))
		reject(append(slices.Clone(args), args[i:i+2]...))
	}
	for flag, invalid := range map[string][]string{
		"--deployment":         {"dep-" + strings.Repeat("A", 32), "short"},
		"--owner":              {strings.Repeat("0", 64), "01" + strings.Repeat("0", 62)},
		"--agent":              {strings.Repeat("0", 64), strings.Repeat("ab", 31)},
		"--release":            {strings.Repeat("AB", 32), privateMarker},
		"--release-generation": {"0", "+1", "01", "9223372036854775808"},
		"--start-ms":           {"0", "-1", "01", "9223372036854775808", args[slices.Index(args, "--end-ms")+1]},
		"--end-ms":             {"0", "1", "9223372036854775808"},
	} {
		for _, bad := range invalid {
			call := slices.Clone(args)
			call[slices.Index(call, flag)+1] = bad
			reject(call)
		}
	}
	index := slices.Index(args, "--member") + 1
	member := args[index]
	key := strings.Split(member, ",")[2]
	for _, bad := range []string{
		privateMarker, strings.Repeat(",", 5000), member + ",", member + ",/ip4/127.0.0.1/tcp/8888",
		strings.Replace(member, "job-1", "job/1", 1), strings.Replace(member, "lease-1", "lease-3", 1),
		strings.Replace(member, key, strings.ToUpper(key), 1), strings.Replace(member, key, strings.Repeat("0", 64), 1),
		strings.Replace(member, "127.0.0.1", "0.0.0.0", 1), strings.Replace(member, "9001", "0", 1),
		args[index+2],
	} {
		call := slices.Clone(args)
		call[index] = bad
		reject(call)
	}
}

func TestLockPlacementBoundedInputs(t *testing.T) {
	args, _ := placementFixture(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	for i, limit := range []int{manifest.MaxBytes, 2*maxApprovalBytes + 1, 2*release.MaxEnvelope + 1} {
		call := slices.Clone(args)
		call[i+1] = "-"
		controlFailure(t, t.Context(), strings.NewReader(privateMarker), errInput, call...)
		controlFailure(t, t.Context(), strings.NewReader(strings.Repeat("a", limit+1)), errInput, call...)
		controlFailure(t, t.Context(), r, context.DeadlineExceeded, append(call, "--timeout", "30ms")...)
		call[1+(i+1)%3] = "-"
		controlFailure(t, t.Context(), nil, errArguments, call...)
	}
}

// Use the real parser and signed disposable approvals. Only the authenticated
// transport is substituted so we can exercise inconsistent server replies.
func readPlacementFixture(t *testing.T, stdin int) *pb.LockPlacementRequest {
	t.Helper()
	args, inputs := placementFixture(t)
	return parsePlacementFixture(t, stdin, args, inputs)
}

func parsePlacementFixture(t *testing.T, stdin int, args []string, inputs [3][]byte) *pb.LockPlacementRequest {
	t.Helper()
	cmd := &cobra.Command{}
	var options controlOptions
	bindUniqueString(cmd, "profile", "", &options.dir)
	options.placement.bind(cmd, &options.timeout, 5*time.Second)
	if stdin >= 0 {
		cmd.SetIn(bytes.NewReader(inputs[stdin]))
		args[stdin+1] = "-"
	}
	if err := cmd.ParseFlags(args[1:]); err != nil {
		t.Fatal(err)
	}
	req, err := options.placement.load(t.Context(), cmd, cmd.Flags().Args())
	if err != nil {
		t.Fatal(err)
	}
	req.Header = &pb.Header{Major: rpc.Major, Profile: "lab", RequestId: "selection"}
	if !bytes.Equal(req.ManifestYaml, inputs[0]) || hex.EncodeToString(req.PlanApproval)+"\n" != string(inputs[1]) ||
		hex.EncodeToString(req.ReleaseApproval)+"\n" != string(inputs[2]) || req.ReleaseGeneration != 9007199254740993 ||
		!slices.Equal(req.Members[1].Addresses, []string{"/ip4/127.0.0.1/tcp/9002", "/ip4/127.0.0.1/udp/9002/quic-v1"}) {
		t.Fatal("placement inputs changed")
	}
	return req
}

func TestLockPlacementHandover(t *testing.T) {
	args, inputs := placementFixture(t)
	fixed := parsePlacementFixture(t, -1, args, inputs)
	fixed.Generation = 7
	cut := fixed.StartMs + 60_000
	text := strconv.FormatInt(cut, 10)
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	const addr = "/ip4/127.0.0.1/tcp/9004"
	target := fmt.Sprintf("job-4,lease-4,%x,%s", pub, addr)
	extra := []string{"--member", target, "--handover-ms", text}
	call := append(slices.Clone(args), extra...)
	reject := func(tail ...string) {
		t.Helper()
		controlFailure(t, t.Context(), nil, errArguments, append(slices.Clone(args), tail...)...)
	}
	reject(extra[:2]...)
	reject(extra[2:]...)
	reject(append(slices.Clone(extra), extra[2:]...)...)
	reject(append(slices.Clone(extra), extra[:2]...)...)
	for _, invalid := range []string{"", "-1", "0", "0" + text, "+" + text, "9223372036854775808", privateMarker,
		strconv.FormatInt(fixed.StartMs, 10), strconv.FormatInt(fixed.EndMs, 10)} {
		reject("--member", target, "--handover-ms", invalid)
	}

	ctx := t.Context()
	before := time.UnixMilli(cut).Add(-time.Nanosecond)
	initial, err := placement.Verify(ctx, fixed, before)
	if err != nil || initial.Standby != nil || fixed.HandoverMs != 0 {
		t.Fatal("legacy placement changed", err)
	}
	req := parsePlacementFixture(t, -1, call, inputs)
	req.Generation = fixed.Generation
	got, err := placement.Verify(ctx, req, before)
	if err != nil || got.Standby == nil || req.HandoverMs != cut || len(req.Members) != 4 {
		t.Fatal("handover rejected before the boundary", err)
	}
	// Derive the expected windows and commitments independently from the
	// unchanged three-provider fixture. Only A ends early.
	expected := [4]routing.SelectionMember{initial.Members[0], initial.Members[1], initial.Members[2], initial.Members[0]}
	expected[0].Slot.EndsMS = cut
	d := &expected[3]
	d.Slot.Provider, d.Slot.Job, d.Slot.ID, d.Slot.StartsMS = [32]byte(pub), "job-4", "lease-4", cut
	d.Endpoint, err = loopback.Commitment("research", pub, []string{addr})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := routing.SelectHandover(initial.Release, fixed.DeploymentId, expected)
	if err != nil || digest == initial.Digest || got.Digest != digest ||
		got.Members != [3]routing.SelectionMember(expected[:3]) || *got.Standby != *d {
		t.Fatal("wrong standby, lease limits, slot windows or digest", err)
	}
	for _, at := range []time.Time{time.UnixMilli(cut), time.UnixMilli(cut + 1)} {
		if _, err := placement.Verify(ctx, req, at); !errors.Is(err, placement.ErrInvalid) {
			t.Fatal("stale placement accepted", err)
		}
	}
	for _, change := range []func(*pb.LockPlacementRequest){
		func(q *pb.LockPlacementRequest) { q.Members[3].Job = q.Members[1].Job },
		func(q *pb.LockPlacementRequest) { q.Members[3].Lease = q.Members[2].Lease },
		func(q *pb.LockPlacementRequest) { q.Members[3].Provider = q.Members[0].Provider },
		func(q *pb.LockPlacementRequest) { q.Members[3].Provider = q.Owner },
		func(q *pb.LockPlacementRequest) { q.Members[3].Addresses = q.Members[1].Addresses },
		func(q *pb.LockPlacementRequest) { q.Members[3].Addresses = []string{"/ip4/0.0.0.0/tcp/9004"} },
	} {
		q := proto.Clone(req).(*pb.LockPlacementRequest)
		change(q)
		if _, err := placement.Verify(ctx, q, before); !errors.Is(err, placement.ErrInvalid) {
			t.Fatal("invalid standby accepted", err)
		}
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := placement.Verify(stopped, req, before); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation", err)
	}
	client := &placementClient{
		snapshot: &pb.Status{Major: rpc.Major, Profile: "lab", Generation: fixed.Generation, State: pb.Status_STATE_READY},
		reply:    &pb.LockPlacementResponse{RequestId: req.Header.RequestId, Generation: fixed.Generation, DeploymentId: req.DeploymentId, SelectionSha256: initial.Digest[:]},
	}
	var out bytes.Buffer
	h := &pb.Header{Major: rpc.Major, Profile: "lab", RequestId: "status"}
	if err := submitPlacement(ctx, client, h, req, json.NewEncoder(&out)); !errors.Is(err, errReply) || out.Len() != 0 {
		t.Fatal("accepted a three-member acknowledgement for a handover", err)
	}
	client.calls, client.reply.SelectionSha256 = 0, digest[:]
	if err := submitPlacement(ctx, client, h, req, json.NewEncoder(&out)); err != nil || !strings.Contains(out.String(), hex.EncodeToString(digest[:])) {
		t.Fatal("handover acknowledgement", err)
	}
}

type placementClient struct {
	pb.ControlClient
	snapshot *pb.Status
	reply    *pb.LockPlacementResponse
	calls    int
	err      error
}

func (c *placementClient) GetStatus(_ context.Context, req *pb.StatusRequest, _ ...grpc.CallOption) (*pb.Status, error) {
	if req.Header.RequestId != "status" || c.calls != 0 {
		return nil, errors.New("wrong request order")
	}
	c.calls++
	return c.snapshot, nil
}

func (c *placementClient) LockPlacement(_ context.Context, req *pb.LockPlacementRequest, _ ...grpc.CallOption) (*pb.LockPlacementResponse, error) {
	if c.calls != 1 || req.Generation != c.snapshot.Generation || req.Header.RequestId != "selection" {
		return nil, errors.New("wrong boot or request order")
	}
	c.calls++
	return c.reply, c.err
}

func TestLockPlacementVerifiesBeforeSubmission(t *testing.T) {
	const boot = uint64(9007199254740999)
	statusHeader := &pb.Header{Major: rpc.Major, Profile: "lab", RequestId: "status"}
	snapshot := &pb.Status{Major: rpc.Major, Profile: "lab", Generation: boot, State: pb.Status_STATE_READY, Capabilities: 511}
	for i := -1; i < 3; i++ {
		req := readPlacementFixture(t, i)
		req.Generation = boot
		selection, err := placement.Verify(t.Context(), req, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for j, m := range selection.Members {
			s := m.Slot
			if s.Job != fmt.Sprintf("job-%d", j+1) || s.WorkerMemoryBytes != 512<<20 || s.StorageBytes != 4<<20 ||
				s.TrafficBytesPerSecond != 1<<20 || s.MaxSpendMicrounits != 0 || s.Limits != selection.Release.Limits() {
				t.Fatal("slot order or accepted bounds changed")
			}
		}
		req.Generation = 0
		ack := &pb.LockPlacementResponse{RequestId: req.Header.RequestId, Generation: boot, DeploymentId: req.DeploymentId, SelectionSha256: selection.Digest[:]}
		client := &placementClient{snapshot: snapshot, reply: ack}
		var out bytes.Buffer
		err = submitPlacement(t.Context(), client, statusHeader, req, json.NewEncoder(&out))
		want := fmt.Sprintf("{\"deployment_id\":%q,\"selection_sha256\":\"%x\",\"generation\":\"9007199254740999\"}\n", req.DeploymentId, selection.Digest)
		if err != nil || client.calls != 2 || out.String() != want {
			t.Fatal("unexpected placement result", err)
		}
	}
	req := readPlacementFixture(t, -1)
	for _, change := range []func(*pb.LockPlacementRequest){
		func(r *pb.LockPlacementRequest) { r.PlanApproval[0] ^= 1 },
		func(r *pb.LockPlacementRequest) { r.ReleaseApproval[0] ^= 1 },
		func(r *pb.LockPlacementRequest) { r.ReleaseSha256[0] ^= 1 },
		func(r *pb.LockPlacementRequest) { r.ReleaseGeneration++ },
		func(r *pb.LockPlacementRequest) {
			r.EndMs = time.Now().Add(-time.Second).UnixMilli()
			r.StartMs = r.EndMs - 1000
		},
		func(r *pb.LockPlacementRequest) { r.Members[1].Addresses = r.Members[0].Addresses },
		func(r *pb.LockPlacementRequest) { r.Members[0].Provider = r.Owner },
	} {
		modified := proto.Clone(req).(*pb.LockPlacementRequest)
		change(modified)
		client := &placementClient{snapshot: snapshot}
		var out bytes.Buffer
		err := submitPlacement(t.Context(), client, statusHeader, modified, json.NewEncoder(&out))
		if !errors.Is(err, errSelection) || out.Len() != 0 || client.calls != 1 {
			t.Fatal("unverified selection submitted", err)
		}
	}
}

func TestLockPlacementRejectsUnboundReplies(t *testing.T) {
	req := readPlacementFixture(t, -1)
	statusHeader := &pb.Header{Major: rpc.Major, Profile: "lab", RequestId: "status"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	stopped := &placementClient{}
	var untouched bytes.Buffer
	if err := submitPlacement(ctx, stopped, statusHeader, req, json.NewEncoder(&untouched)); !errors.Is(err, context.Canceled) ||
		stopped.calls != 0 || untouched.Len() != 0 {
		t.Fatal("canceled selection contacted control client")
	}
	snapshot := &pb.Status{Major: rpc.Major, Profile: "lab", Generation: 2, State: pb.Status_STATE_READY, Capabilities: 511}
	req.Generation = snapshot.Generation
	selection, err := placement.Verify(t.Context(), req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*placementClient){
		func(c *placementClient) { c.snapshot = nil },
		func(c *placementClient) { c.snapshot.Profile = privateMarker },
		func(c *placementClient) { c.snapshot.Generation = 0 },
		func(c *placementClient) { c.snapshot.State = pb.Status_STATE_DRAINING },
		func(c *placementClient) { c.reply = nil },
		func(c *placementClient) { c.reply.RequestId = privateMarker },
		func(c *placementClient) { c.reply.Generation++ },
		func(c *placementClient) { c.reply.DeploymentId = privateMarker },
		func(c *placementClient) { c.reply.SelectionSha256[0] ^= 1 },
		func(c *placementClient) { c.reply.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
		func(c *placementClient) { c.err = status.Error(codes.Aborted, privateMarker) },
	} {
		client := &placementClient{snapshot: proto.Clone(snapshot).(*pb.Status), reply: &pb.LockPlacementResponse{
			RequestId: req.Header.RequestId, Generation: snapshot.Generation, DeploymentId: req.DeploymentId, SelectionSha256: bytes.Clone(selection.Digest[:]),
		}}
		change(client)
		var out bytes.Buffer
		err := submitPlacement(t.Context(), client, statusHeader, req, json.NewEncoder(&out))
		if err == nil || out.Len() != 0 || strings.Contains(err.Error(), privateMarker) {
			t.Fatal("accepted invalid daemon result or leaked a detail")
		}
	}
}
