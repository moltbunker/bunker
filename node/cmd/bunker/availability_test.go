package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestAvailabilityArguments(t *testing.T) {
	args := []string{"availability", "--profile", t.TempDir(), "--generation", "9007199254740993"}
	reject := func(call []string) {
		t.Helper()
		controlFailure(t, t.Context(), nil, errArguments, call...)
	}
	for i := 1; i < len(args); i += 2 {
		reject(slices.Delete(slices.Clone(args), i, i+2))
		reject(append(slices.Clone(args), args[i:i+2]...))
	}
	for _, invalid := range []string{"", "0", "01", "-1", "+1", "1.1", " 1", "0x1", "18446744073709551616", privateMarker} {
		reject(append(slices.Clone(args[:4]), invalid))
	}
	for _, bad := range [][]string{
		{privateMarker}, {"--standby", "--standby"}, {"--standby=false"}, {"--standby=" + privateMarker},
		{"--timeout=61s"}, {"--timeout=0s"}, {"--timeout=1s", "--timeout=2s"}, {"--public"}, {"--id", privateMarker},
	} {
		reject(append(slices.Clone(args), bad...))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	controlFailure(t, ctx, nil, context.Canceled, args...)
	controlFailure(t, ctx, nil, context.Canceled, append(args, "--standby")...)
}

func availabilityFixture() (*pb.AvailabilityRequest, *pb.Availability) {
	const now = int64(1_800_000_000_000)
	req := &pb.AvailabilityRequest{Header: launchHeader("availability"), Generation: 9007199254740993}
	return req, &pb.Availability{
		RequestId: req.Header.RequestId, Generation: req.Generation,
		ReleaseSha256: bytes.Repeat([]byte{0xab}, 32), ActivationSha256: bytes.Repeat([]byte{0xcd}, 32),
		IssuedMs: now, HandoverMs: now + 10000, ExpiresMs: now + 60000, ClockErrorMs: 40, CutoffMs: now + 59960,
		ObservedMs: now + 20000, EstimateMs: now + 20001, Window: pb.Availability_WINDOW_ELIGIBLE, Eligible: 14,
		Reader: &pb.ReaderStatus{Seeds: 13, Last: &pb.ReadObservation{
			CompletedMs: now + 19000, Lookups: 12, Queries: 8, Directory: 3, Responder: 4, Outcome: pb.ReadObservation_OUTCOME_ANSWERED,
		}},
	}
}

func availabilityOutput(t *testing.T, req *pb.AvailabilityRequest, reply *pb.Availability) map[string]any {
	t.Helper()
	before := proto.Clone(reply)
	raw, err := proto.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	var decoded pb.Availability
	if err := rpc.DecodeControl(raw, &decoded); err != nil {
		t.Fatal("availability rejected on wire", err)
	}
	var out bytes.Buffer
	if err := writeAvailability(json.NewEncoder(&out), req, &decoded); err != nil {
		t.Fatal("availability projection", err)
	}
	var got map[string]any
	if !proto.Equal(before, &decoded) || json.Unmarshal(out.Bytes(), &got) != nil {
		t.Fatal("mutated observation or invalid JSON")
	}
	return got
}

func TestAvailabilityReader(t *testing.T) {
	req, reply := availabilityFixture()
	got := availabilityOutput(t, req, reply)
	want := map[string]any{
		"request_id": "availability", "generation": "9007199254740993",
		"release_sha256": strings.Repeat("ab", 32), "activation_sha256": strings.Repeat("cd", 32),
		"observed_ms": "1800000020000", "estimate_ms": "1800000020001", "issued_ms": "1800000000000",
		"handover_ms": "1800000010000", "expires_ms": "1800000060000", "clock_error_ms": "40", "cutoff_ms": "1800000059960",
		"eligible": []any{"B", "C", "D"}, "window": "eligible",
		"reader": map[string]any{
			"seeds": []any{"A", "C", "D"}, "eligible_seeds": []any{"C", "D"},
			"last": map[string]any{
				"completed_ms": "1800000019000", "lookups": []any{"C", "D"}, "queries": []any{"D"},
				"directory": "C", "responder": "D", "outcome": "answered",
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("lost signed order, observation, pins or timestamp precision", got)
	}
	reply.Reader.Last = nil
	reply.HandoverMs, reply.ClockErrorMs, reply.CutoffMs = 0, 0, reply.ExpiresMs
	reply.EstimateMs, reply.Eligible, reply.Reader.Seeds = reply.ObservedMs, 7, 2
	got = availabilityOutput(t, req, reply)
	if h, ok := got["handover_ms"]; !ok || h != nil || got["clock_error_ms"] != "0" ||
		!reflect.DeepEqual(got["reader"], map[string]any{"seeds": []any{"B"}, "eligible_seeds": []any{"B"}, "last": nil}) {
		t.Fatal("inferred a handover or a read for an idle fixed reader")
	}
}

func TestAvailabilityUnobservedRepliesAndClockLoss(t *testing.T) {
	req, reply := availabilityFixture()
	last := reply.Reader.Last
	last.Lookups, last.Queries, last.Directory, last.Responder = 4, 0, 0, 0
	last.Outcome = pb.ReadObservation_OUTCOME_UNAVAILABLE
	got := availabilityOutput(t, req, reply)
	if !reflect.DeepEqual(got["reader"].(map[string]any)["last"], map[string]any{
		"completed_ms": "1800000019000", "lookups": []any{"C"}, "queries": []any{}, "directory": nil, "responder": nil, "outcome": "unavailable",
	}) {
		t.Fatal("a failed lookup was projected as a response")
	}
	reply.Window, reply.Eligible, reply.ObservedMs, reply.EstimateMs = pb.Availability_WINDOW_CLOCK_LOST, 0, 0, 0
	last.CompletedMs = 0
	last.Outcome = pb.ReadObservation_OUTCOME_DENIED
	got = availabilityOutput(t, req, reply)
	failed := got["reader"].(map[string]any)["last"].(map[string]any)
	if stamp, found := failed["completed_ms"]; !found || stamp != nil || failed["outcome"] != "denied" {
		t.Fatal("lost clock must retain a failed read without a timestamp")
	}
	reply.Reader.Last = nil
	got = availabilityOutput(t, req, reply)
	for _, field := range []string{"observed_ms", "estimate_ms"} {
		if value, ok := got[field]; !ok || value != nil {
			t.Fatal("clock loss reported a trusted sample")
		}
	}
	if got["window"] != "clock_lost" || !reflect.DeepEqual(got["eligible"], []any{}) ||
		!reflect.DeepEqual(got["reader"].(map[string]any)["eligible_seeds"], []any{}) {
		t.Fatal("clock loss retained eligibility")
	}
}

func TestAvailabilityStandby(t *testing.T) {
	req, reply := availabilityFixture()
	req.Standby, reply.Reader = true, nil
	reply.Standby = &pb.StandbyStatus{Stage: pb.StandbyStatus_STAGE_PUBLISHED, VerifiedMs: reply.HandoverMs + 100, Sources: 6}
	got := availabilityOutput(t, req, reply)
	if _, present := got["reader"]; present || !reflect.DeepEqual(got["standby"], map[string]any{
		"stage": "published", "verified_ms": "1800000010100", "sources": []any{"B", "C"}, "exhausted": false,
	}) {
		t.Fatal("standby projection reported a different observation")
	}
	reply.Standby = &pb.StandbyStatus{Stage: pb.StandbyStatus_STAGE_WAITING_SOURCES, Sources: 2, Exhausted: true}
	got = availabilityOutput(t, req, reply)
	if !reflect.DeepEqual(got["standby"], map[string]any{
		"stage": "waiting_sources", "verified_ms": nil, "sources": []any{"B"}, "exhausted": true,
	}) {
		t.Fatal("inferred local verification before retention")
	}
}

func TestAvailabilityScheduleBoundaries(t *testing.T) {
	req, reply := availabilityFixture()
	reply.Reader.Last = nil
	for _, tt := range []struct {
		when              int64
		window            pb.Availability_Window
		label             string
		mask              uint32
		eligible, invited []any
	}{
		{reply.IssuedMs, pb.Availability_WINDOW_BEFORE_START, "before_start", 0, []any{}, []any{}},
		{reply.HandoverMs - 41, pb.Availability_WINDOW_ELIGIBLE, "eligible", 7, []any{"A", "B", "C"}, []any{"A", "C"}},
		{reply.HandoverMs - 40, pb.Availability_WINDOW_ELIGIBLE, "eligible", 6, []any{"B", "C"}, []any{"C"}},
		{reply.HandoverMs + 40, pb.Availability_WINDOW_ELIGIBLE, "eligible", 14, []any{"B", "C", "D"}, []any{"C", "D"}},
		{reply.CutoffMs, pb.Availability_WINDOW_CUTOFF, "cutoff", 0, []any{}, []any{}},
		{reply.ExpiresMs + 40, pb.Availability_WINDOW_EXPIRED, "expired", 0, []any{}, []any{}},
	} {
		reply.ObservedMs, reply.EstimateMs = tt.when, tt.when
		reply.Window, reply.Eligible = tt.window, tt.mask
		got := availabilityOutput(t, req, reply)
		if got["window"] != tt.label || !reflect.DeepEqual(got["eligible"], tt.eligible) ||
			!reflect.DeepEqual(got["reader"].(map[string]any)["eligible_seeds"], tt.invited) {
			t.Fatal("wrong schedule or invited-reader eligibility", tt.label, tt.when)
		}
	}
}

func TestAvailabilityLastReadRemainsHistorical(t *testing.T) {
	req, reply := availabilityFixture()
	reply.ObservedMs, reply.EstimateMs = reply.ExpiresMs+40, reply.ExpiresMs+40
	reply.Window, reply.Eligible = pb.Availability_WINDOW_EXPIRED, 0
	for outcome, name := range map[pb.ReadObservation_Outcome]string{
		pb.ReadObservation_OUTCOME_MISSING:  "missing",
		pb.ReadObservation_OUTCOME_CANCELED: "canceled",
		pb.ReadObservation_OUTCOME_DEADLINE: "deadline",
		pb.ReadObservation_OUTCOME_DENIED:   "denied",
	} {
		var responder any
		reply.Reader.Last.Outcome, reply.Reader.Last.Responder = outcome, 0
		if outcome == pb.ReadObservation_OUTCOME_MISSING {
			reply.Reader.Last.Responder, responder = 4, "D"
		}
		got := availabilityOutput(t, req, reply)
		last := got["reader"].(map[string]any)["last"].(map[string]any)
		if got["window"] != "expired" || last["outcome"] != name || last["responder"] != responder ||
			last["completed_ms"] != "1800000019000" || !reflect.DeepEqual(got["eligible"], []any{}) {
			t.Fatal("read history changed schedule eligibility or response", name)
		}
	}
}

func TestAvailabilityRejectsMismatchedOrMalformedReply(t *testing.T) {
	for _, mutate := range []func(*pb.Availability){
		func(a *pb.Availability) { a.RequestId = privateMarker },
		func(a *pb.Availability) { a.Generation++ },
		func(a *pb.Availability) { a.Window = 99 },
		func(a *pb.Availability) { a.Reader.Seeds = 16 },
		func(a *pb.Availability) { a.Reader.Last.Queries = 32 },
		func(a *pb.Availability) { a.Reader.Last.Outcome = 99 },
		func(a *pb.Availability) { a.Reader.Last.Directory = 5 },
		func(a *pb.Availability) { a.Reader.Last.Responder = 0 },
		func(a *pb.Availability) { a.Reader.Last.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
		func(a *pb.Availability) {
			a.Standby = &pb.StandbyStatus{Stage: pb.StandbyStatus_STAGE_WAITING_SOURCES, Sources: 2, Exhausted: true}
		},
		func(a *pb.Availability) { a.ActivationSha256 = a.ReleaseSha256 },
	} {
		req, reply := availabilityFixture()
		mutate(reply)
		var out bytes.Buffer
		if err := writeAvailability(json.NewEncoder(&out), req, reply); !errors.Is(err, errReply) || out.Len() != 0 {
			t.Fatal("invalid observation reached output")
		}
	}
	req, reply := availabilityFixture()
	req.Standby = true
	if !errors.Is(writeAvailability(json.NewEncoder(io.Discard), req, reply), errReply) ||
		!errors.Is(writeAvailability(json.NewEncoder(io.Discard), req, nil), errReply) {
		t.Fatal("accepted the wrong role or missing reply")
	}
}

// Only GetAvailability is implemented. An automatic status refresh or
// query retry would select a different observation from the requested boot.
type availabilityClient struct {
	pb.ControlClient
	request *pb.AvailabilityRequest
	reply   *pb.Availability
	err     error
	cancel  context.CancelFunc
}

func (c *availabilityClient) GetAvailability(_ context.Context, req *pb.AvailabilityRequest, _ ...grpc.CallOption) (*pb.Availability, error) {
	c.request = req
	if c.cancel != nil {
		c.cancel()
	}
	return c.reply, c.err
}

func TestAvailabilityCallCancellationAndRedaction(t *testing.T) {
	req, reply := availabilityFixture()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := &availabilityClient{reply: reply, cancel: cancel}
	var out bytes.Buffer
	if err := showAvailability(ctx, client, req, json.NewEncoder(&out)); !errors.Is(err, context.Canceled) || out.Len() != 0 || client.request != req {
		t.Fatal("returned an observation after cancellation")
	}
	client.request = nil
	if err := showAvailability(ctx, client, req, json.NewEncoder(&out)); !errors.Is(err, context.Canceled) || client.request != nil {
		t.Fatal("sent a canceled request")
	}
	client.cancel = nil
	client.err = status.Error(codes.PermissionDenied, privateMarker)
	if err := showAvailability(t.Context(), client, req, json.NewEncoder(&out)); err == nil || strings.Contains(err.Error(), privateMarker) || out.Len() != 0 {
		t.Fatal("exposed daemon error or observation")
	}
}
