package rpc

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestPlacementCodec(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	input := &v1.LockPlacementRequest{
		Header: controlHeader(), Generation: 9, DeploymentId: "dep-" + strings.Repeat("c", 32),
		ManifestYaml: []byte("yaml"), PlanApproval: []byte{1}, ReleaseApproval: []byte{2},
		Owner: key, Agent: key, ReleaseSha256: key, ReleaseGeneration: 1, StartMs: 1, EndMs: 3,
	}
	for range 3 {
		input.Members = append(input.Members, &v1.PlacementTarget{Lease: "l", Job: "j", Provider: key, Addresses: []string{"tcp", "quic"}})
	}
	handover := proto.Clone(input).(*v1.LockPlacementRequest)
	handover.HandoverMs, handover.EndMs = 4, 7
	handover.Members = append(handover.Members, &v1.PlacementTarget{Lease: "d", Job: "spare", Provider: key, Addresses: []string{"tcp"}})
	output := &v1.LockPlacementResponse{RequestId: input.Header.RequestId, Generation: input.Generation, DeploymentId: input.DeploymentId, SelectionSha256: key}
	codec := controlCodec{}
	for _, good := range []proto.Message{input, handover, output} {
		raw, err := codec.Marshal(good)
		if err != nil {
			t.Fatal(err)
		}
		dst := good.ProtoReflect().New().Interface()
		err = codec.Unmarshal(raw, dst)
		raw.Free()
		if err != nil || !proto.Equal(good, dst) {
			t.Fatal("round trip", err)
		}
	}
	for _, edges := range [][3]int64{
		{1, 2, 7}, {1, 3, 7}, {1, 5, 7}, {1, 6, 7},
		{math.MaxInt64 - 5, math.MaxInt64 - 3, math.MaxInt64},
		{math.MaxInt64 - 5, math.MaxInt64 - 2, math.MaxInt64},
	} {
		q := proto.Clone(handover).(*v1.LockPlacementRequest)
		q.StartMs, q.HandoverMs, q.EndMs = edges[0], edges[1], edges[2]
		if err := CheckRequest(q); !errors.Is(err, ErrControl) {
			t.Fatalf("impossible handover %v accepted: %v", edges, err)
		}
		raw, err := proto.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		if err := DecodeControl(raw, &v1.LockPlacementRequest{}); !errors.Is(err, ErrControl) {
			t.Fatal("unusable handover decoded", err)
		}
	}
	for _, change := range []func(*v1.LockPlacementRequest){
		func(q *v1.LockPlacementRequest) { q.Members = append(q.Members, q.Members[0]) },
		func(q *v1.LockPlacementRequest) { q.HandoverMs, q.EndMs = handover.HandoverMs, handover.EndMs },
		func(q *v1.LockPlacementRequest) { q.Members, q.HandoverMs = handover.Members, -1 },
		func(q *v1.LockPlacementRequest) { q.Members, q.HandoverMs = handover.Members, q.StartMs },
		func(q *v1.LockPlacementRequest) { q.Members, q.HandoverMs = handover.Members, q.EndMs },
		func(q *v1.LockPlacementRequest) { q.Members, q.HandoverMs = handover.Members, q.EndMs+1 },
		func(q *v1.LockPlacementRequest) { q.Members, q.HandoverMs = append(handover.Members, q.Members[0]), 2 },
		func(q *v1.LockPlacementRequest) {
			q.Members, q.HandoverMs = append(q.Members, &v1.PlacementTarget{}), 2
		},
		func(q *v1.LockPlacementRequest) { q.Members[2].Addresses = append(q.Members[2].Addresses, "extra") },
		func(q *v1.LockPlacementRequest) { q.Members = q.Members[:2] },
		func(q *v1.LockPlacementRequest) { q.Members[1].ProtoReflect().SetUnknown([]byte{40, 1}) },
		func(q *v1.LockPlacementRequest) { q.Members[1].Lease = "invalid/lease" },
		func(q *v1.LockPlacementRequest) { q.Members[1].Addresses = []string{strings.Repeat("x", 65)} },
		func(q *v1.LockPlacementRequest) { q.Members[0].Provider = make([]byte, 32) },
		func(q *v1.LockPlacementRequest) { q.Generation = 0 },
		func(q *v1.LockPlacementRequest) { q.DeploymentId = "dep-" + strings.Repeat("A", 32) },
		func(q *v1.LockPlacementRequest) { q.StartMs = -1 },
		func(q *v1.LockPlacementRequest) { q.EndMs = q.StartMs },
		func(q *v1.LockPlacementRequest) { q.PlanApproval = make([]byte, 4097) },
		func(q *v1.LockPlacementRequest) { q.ReleaseApproval = make([]byte, 8321) },
		func(q *v1.LockPlacementRequest) { q.ManifestYaml = make([]byte, (128<<10)+1) },
	} {
		q := proto.Clone(input).(*v1.LockPlacementRequest)
		change(q)
		if b, err := codec.Marshal(q); err == nil {
			b.Free()
			t.Fatal("sent invalid placement")
		}
		raw, err := proto.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		dst := proto.Clone(input)
		err = DecodeControl(raw, dst)
		if err == nil || !proto.Equal(dst, input) {
			t.Fatal("accepted invalid request or mutated target")
		}
		if (len(q.Members) > 4 || len(q.Members) == 3 && len(q.Members[2].Addresses) > 2) && !errors.Is(err, ErrSize) {
			t.Fatal("unbounded repeated field", err)
		}
	}
	for _, q := range []*v1.LockPlacementRequest{input, handover} {
		raw, err := proto.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		// A zero handover field is an explicit default on a legacy request,
		// or a second choice that would erase the first on a scheduled one.
		if err := DecodeControl(append(raw, 14<<3, 0), &v1.LockPlacementRequest{}); err == nil {
			t.Fatal("accepted explicit zero or duplicate handover")
		}
	}
	output.SelectionSha256 = make([]byte, 32)
	if b, err := codec.Marshal(output); err == nil {
		b.Free()
		t.Fatal("zero commitment")
	}
}

func TestReservePlacementCodec(t *testing.T) {
	pin := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	req := &v1.ReservePlacementRequest{
		Header: controlHeader(), Generation: 1<<53 + 1, DeploymentId: "dep-" + strings.Repeat("c", 32), SelectionSha256: pin(1),
	}
	reply := &v1.ReservePlacementResponse{
		RequestId: req.Header.RequestId, Generation: req.Generation, DeploymentId: req.DeploymentId,
		SelectionSha256: pin(1), ReceiptSha256: [][]byte{pin(2), pin(3), pin(4)},
	}
	optedIn := proto.Clone(req).(*v1.ReservePlacementRequest)
	optedIn.Standby = true
	four := proto.Clone(reply).(*v1.ReservePlacementResponse)
	four.ReceiptSha256 = append(four.ReceiptSha256, pin(5))
	codec := controlCodec{}
	for _, good := range []proto.Message{req, reply, optedIn, four} {
		raw, err := codec.Marshal(good)
		if err != nil {
			t.Fatal(err)
		}
		dst := good.ProtoReflect().New().Interface()
		err = codec.Unmarshal(raw, dst)
		raw.Free()
		if err != nil || !proto.Equal(good, dst) {
			t.Fatal("round trip", err)
		}
	}
	if CheckReservation(req, reply) != nil || CheckReservation(req, nil) == nil || CheckReservation(nil, reply) == nil {
		t.Fatal("request and reply required")
	}
	if CheckReservation(optedIn, four) != nil || CheckReservation(req, four) == nil || CheckReservation(optedIn, reply) == nil {
		t.Fatal("receipt count not bound to standby opt-in")
	}
	checkStandbyEncoding(t, req, optedIn, 5)
	reject := func(good, bad proto.Message) {
		t.Helper()
		if raw, err := codec.Marshal(bad); err == nil {
			raw.Free()
			t.Fatal("sent invalid request or response")
		}
		raw, err := proto.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		dst := proto.Clone(good)
		err = DecodeControl(raw, dst)
		if err == nil || !proto.Equal(dst, good) {
			t.Fatal("accepted invalid request or response or changed the target")
		}
		if r, ok := bad.(*v1.ReservePlacementResponse); ok && len(r.ReceiptSha256) > 4 && !errors.Is(err, ErrSize) {
			t.Fatal("unbounded receipt field")
		}
	}
	for _, change := range []func(*v1.ReservePlacementRequest){
		func(q *v1.ReservePlacementRequest) { q.Header = nil },
		func(q *v1.ReservePlacementRequest) { q.Generation = 0 },
		func(q *v1.ReservePlacementRequest) { q.DeploymentId = strings.ToUpper(q.DeploymentId) },
		func(q *v1.ReservePlacementRequest) { q.SelectionSha256 = pin(0) },
		func(q *v1.ReservePlacementRequest) { q.SelectionSha256 = pin(1)[:31] },
		func(q *v1.ReservePlacementRequest) { q.ProtoReflect().SetUnknown([]byte{48, 1}) },
	} {
		q := proto.Clone(req).(*v1.ReservePlacementRequest)
		change(q)
		reject(req, q)
	}
	for _, change := range []func(*v1.ReservePlacementResponse){
		func(r *v1.ReservePlacementResponse) { r.Generation = 0 },
		func(r *v1.ReservePlacementResponse) { r.RequestId = "?" },
		func(r *v1.ReservePlacementResponse) { r.DeploymentId = "other" },
		func(r *v1.ReservePlacementResponse) { r.SelectionSha256 = pin(0) },
		func(r *v1.ReservePlacementResponse) { r.ReceiptSha256 = r.ReceiptSha256[:2] },
		func(r *v1.ReservePlacementResponse) { r.ReceiptSha256 = append(r.ReceiptSha256, pin(5), pin(6)) },
		func(r *v1.ReservePlacementResponse) { r.ReceiptSha256[1] = pin(0) },
		func(r *v1.ReservePlacementResponse) { r.ReceiptSha256[2] = pin(2) },
		func(r *v1.ReservePlacementResponse) { r.ReceiptSha256[1] = pin(1) },
		func(r *v1.ReservePlacementResponse) { r.ReceiptSha256[1] = pin(5)[:31] },
		func(r *v1.ReservePlacementResponse) { r.ProtoReflect().SetUnknown([]byte{48, 1}) },
	} {
		r := proto.Clone(reply).(*v1.ReservePlacementResponse)
		change(r)
		reject(reply, r)
	}
	for _, bad := range [][]byte{nil, pin(0), pin(1), pin(2), pin(3), pin(4), pin(5)[:31]} {
		r := proto.Clone(four).(*v1.ReservePlacementResponse)
		r.ReceiptSha256[3] = bad
		reject(four, r)
		if CheckReservation(optedIn, r) == nil {
			t.Fatal("accepted an unbound or repeated standby receipt")
		}
	}
}

// All three consent-bearing requests append exactly one true bit to the
// legacy wire representation. Explicit defaults and duplicate choices fail.
func checkStandbyEncoding(t *testing.T, fixed, standby proto.Message, field byte) {
	t.Helper()
	legacy, err := proto.Marshal(fixed)
	if err != nil {
		t.Fatal(err)
	}
	scheduled, err := proto.Marshal(standby)
	if err != nil || !bytes.Equal(scheduled, append(legacy, field<<3, 1)) {
		t.Fatal("unexpected standby wire encoding", err)
	}
	for _, raw := range [][]byte{legacy, scheduled} {
		for _, bad := range []byte{0, 2} {
			dst := proto.Clone(fixed)
			if err := DecodeControl(append(raw, field<<3, bad), dst); err == nil || !proto.Equal(dst, fixed) {
				t.Fatal("accepted ambiguous standby flag or changed destination")
			}
		}
	}
}
