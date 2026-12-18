package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestReservePlacementArguments(t *testing.T) {
	args := []string{"reserve-placement", "--profile", t.TempDir(), "--deployment", "dep-" + strings.Repeat("a", 32), "--selection", strings.Repeat("b", 64)}
	reject := func(call []string) {
		t.Helper()
		controlFailure(t, t.Context(), nil, errArguments, call...)
	}
	for i := 1; i < len(args); i += 2 {
		reject(slices.Delete(slices.Clone(args), i, i+2))
		reject(append(slices.Clone(args), args[i:i+2]...))
	}
	for _, bad := range []string{"", strings.Repeat("0", 64), strings.Repeat("A", 64), strings.Repeat("b", 63), privateMarker} {
		call := slices.Clone(args)
		call[6] = bad
		reject(call)
		call[4], call[6] = bad, args[6]
		reject(call)
	}
	for _, bad := range [][]string{{privateMarker}, {"--selection=" + privateMarker}, {"--timeout=61s"}, {"--timeout=1s", "--timeout=2s"}, {"--profile="}, {"--member", "peer"},
		{"--standby", "--standby"}, {"--standby=false"}, {"--standby=" + privateMarker}, {"--handover-ms", "1"}} {
		reject(append(slices.Clone(args), bad...))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	controlFailure(t, ctx, nil, context.Canceled, args...)
	controlFailure(t, ctx, nil, context.Canceled, append(args, "--standby")...)
}

// A substituted transport checks request sequencing and response binding.
type reservationClient struct {
	placementClient
	res *pb.ReservePlacementResponse
}

func (c *reservationClient) ReservePlacement(_ context.Context, r *pb.ReservePlacementRequest, _ ...grpc.CallOption) (*pb.ReservePlacementResponse, error) {
	if c.calls != 1 || r.Generation != c.snapshot.Generation || r.Header.RequestId != "reserve" || rpc.CheckRequest(r) != nil {
		return nil, errors.New("wrong request order")
	}
	c.calls++
	return c.res, c.err
}

func TestReservePlacementResult(t *testing.T) {
	pin := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	const boot = uint64(1<<53 + 1)
	header := &pb.Header{Major: rpc.Major, Profile: "lab", RequestId: "status"}
	req := &pb.ReservePlacementRequest{Header: &pb.Header{Major: rpc.Major, Profile: "lab", RequestId: "reserve"},
		DeploymentId: "dep-" + strings.Repeat("a", 32), SelectionSha256: pin(7)}
	fixture := func() *reservationClient {
		return &reservationClient{
			placementClient: placementClient{snapshot: &pb.Status{Major: rpc.Major, Profile: "lab", Generation: boot, State: pb.Status_STATE_READY, Capabilities: 511}},
			res: &pb.ReservePlacementResponse{RequestId: "reserve", Generation: boot, DeploymentId: req.DeploymentId,
				SelectionSha256: pin(7), ReceiptSha256: [][]byte{pin(2), pin(3), pin(4)}},
		}
	}
	var out bytes.Buffer
	run := func(c *reservationClient) error {
		out.Reset()
		req.Generation = 0
		return submitReservation(t.Context(), c, header, req, json.NewEncoder(&out))
	}
	c := fixture()
	err := run(c)
	want := fmt.Sprintf("{\"deployment_id\":%q,\"selection_sha256\":\"%x\",\"generation\":\"%d\",\"receipt_sha256\":[\"%x\",\"%x\",\"%x\"]}\n",
		req.DeploymentId, pin(7), boot, pin(2), pin(3), pin(4))
	if err != nil || c.calls != 2 || out.String() != want {
		t.Fatal("wrong receipt order or precision", err)
	}
	c = fixture()
	c.err = status.Error(codes.OutOfRange, privateMarker)
	if err := run(c); err == nil || !strings.Contains(err.Error(), "unconfirmed offer expired") ||
		strings.Contains(err.Error(), privateMarker) || c.calls != 2 || out.Len() != 0 {
		t.Fatal("missing recovery guidance or exposed peer error", err)
	}
	for _, change := range []func(*reservationClient){
		func(c *reservationClient) { c.snapshot = nil },
		func(c *reservationClient) { c.snapshot.Profile = privateMarker },
		func(c *reservationClient) { c.snapshot.State = pb.Status_STATE_DRAINING },
		func(c *reservationClient) { c.snapshot.Generation = 0 },
	} {
		c := fixture()
		change(c)
		if err := run(c); err == nil || out.Len() != 0 || c.calls != 1 {
			t.Fatal("reserved while unavailable", err)
		}
	}
	for _, change := range []func(*reservationClient){
		func(c *reservationClient) { c.res = nil },
		func(c *reservationClient) { c.res.Generation-- },
		func(c *reservationClient) { c.res.RequestId = privateMarker },
		func(c *reservationClient) { c.res.DeploymentId = privateMarker },
		func(c *reservationClient) { c.res.SelectionSha256[0] ^= 1 },
		func(c *reservationClient) { c.res.ReceiptSha256[0] = pin(4) },
		func(c *reservationClient) { c.res.ReceiptSha256 = c.res.ReceiptSha256[:2] },
		func(c *reservationClient) { c.res.ReceiptSha256 = append(c.res.ReceiptSha256, pin(5)) },
		func(c *reservationClient) { c.res.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
		func(c *reservationClient) { c.err = status.Error(codes.Aborted, privateMarker) },
		func(c *reservationClient) { c.err = context.Canceled },
	} {
		c := fixture()
		change(c)
		err := run(c)
		if err == nil || out.Len() != 0 || c.calls != 2 || strings.Contains(err.Error(), privateMarker) || !strings.Contains(err.Error(), "same deployment and selection") {
			t.Fatal("automatic retry, incomplete warning or exposed a response", err)
		}
	}
	req.Standby = true
	c = fixture()
	if err := run(c); !errors.Is(err, errReply) || !strings.Contains(err.Error(), "--standby") || out.Len() != 0 {
		t.Fatal("accepted missing standby receipt or omitted retry guidance", err)
	}
	c = fixture()
	c.res.ReceiptSha256 = append(c.res.ReceiptSha256, pin(5))
	want = fmt.Sprintf("{\"deployment_id\":%q,\"selection_sha256\":\"%x\",\"generation\":\"%d\",\"receipt_sha256\":[\"%x\",\"%x\",\"%x\",\"%x\"]}\n",
		req.DeploymentId, pin(7), boot, pin(2), pin(3), pin(4), pin(5))
	if err := run(c); err != nil || c.calls != 2 || out.String() != want {
		t.Fatal("wrong standby receipt order or precision", err)
	}
}
