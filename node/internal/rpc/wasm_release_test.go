package rpc

import (
	"errors"
	"fmt"
	"math"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestWasmReleaseBounds(t *testing.T) {
	q := &v1.PrepareWasmReleaseRequest{
		Header:    &v1.Header{Major: Major, RequestId: "release", Profile: "lab"},
		Directory: "/work/build", Owner: agentPin(1), Agent: agentPin(2),
		Component: agentPin(3), Receipt: agentPin(4), Public: true,
		Generation: math.MaxInt64, Previous: agentPin(5), Probe: make([]byte, maxAgentProbe),
		Seconds: maxAgentSeconds, AdditionalRoutes: []string{"a", "b", "c", "d", "e", "f", "g"},
	}
	for i := 1; i <= 3; i++ {
		q.Providers = append(q.Providers, &v1.WasmReleasePeer{Slot: uint32(i), Key: agentPin(byte(i + 1)), Endpoint: fmt.Sprintf("/ip4/127.0.0.1/tcp/880%d", i)})
		q.Spares = append(q.Spares, &v1.WasmReleasePeer{Slot: uint32(i), Key: agentPin(byte(i + 4)), Endpoint: fmt.Sprintf("/ip4/127.0.0.1/udp/881%d/quic-v1", i)})
	}
	raw, err := proto.Marshal(q)
	var got v1.PrepareWasmReleaseRequest
	if err != nil || DecodeControl(raw, &got) != nil || !proto.Equal(q, &got) {
		t.Fatal("valid release refused", err)
	}
	for name, change := range map[string]func(*v1.PrepareWasmReleaseRequest){
		"public":         func(v *v1.PrepareWasmReleaseRequest) { v.Public = false },
		"path":           func(v *v1.PrepareWasmReleaseRequest) { v.Directory = "/work/../bad" },
		"owner":          func(v *v1.PrepareWasmReleaseRequest) { v.Owner = nil },
		"generation":     func(v *v1.PrepareWasmReleaseRequest) { v.Generation++ },
		"first":          func(v *v1.PrepareWasmReleaseRequest) { v.Generation = 1 },
		"previous":       func(v *v1.PrepareWasmReleaseRequest) { v.Previous = nil },
		"time":           func(v *v1.PrepareWasmReleaseRequest) { v.Seconds++ },
		"probe":          func(v *v1.PrepareWasmReleaseRequest) { v.Probe = append(v.Probe, 1) },
		"route":          func(v *v1.PrepareWasmReleaseRequest) { v.AdditionalRoutes[1] = "a" },
		"provider":       func(v *v1.PrepareWasmReleaseRequest) { v.Providers[0] = nil },
		"provider order": func(v *v1.PrepareWasmReleaseRequest) { v.Providers[2].Slot = 1 },
		"spare order":    func(v *v1.PrepareWasmReleaseRequest) { v.Spares[2].Slot = 2 },
		"spare key":      func(v *v1.PrepareWasmReleaseRequest) { v.Spares[0].Key = v.Providers[2].Key },
		"spare address":  func(v *v1.PrepareWasmReleaseRequest) { v.Spares[1].Endpoint = v.Providers[2].Endpoint },
		"owner provider": func(v *v1.PrepareWasmReleaseRequest) { v.Providers[0].Key = v.Owner },
	} {
		v := proto.Clone(q).(*v1.PrepareWasmReleaseRequest)
		change(v)
		if CheckRequest(v) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for _, list := range []string{"providers", "spares", "routes"} {
		v := proto.Clone(q).(*v1.PrepareWasmReleaseRequest)
		switch list {
		case "providers":
			v.Providers = append(v.Providers, v.Providers[2])
		case "spares":
			v.Spares = append(v.Spares, v.Spares[2])
		case "routes":
			v.AdditionalRoutes = append(v.AdditionalRoutes, "h")
		}
		raw, err := proto.Marshal(v)
		if err != nil || !errors.Is(DecodeControl(raw, &got), ErrSize) || !proto.Equal(q, &got) {
			t.Errorf("unbounded %s", list)
		}
	}
	draft := &v1.WasmReleaseDraft{RequestId: "release", Payload: make([]byte, 8000), ReceiptJson: make([]byte, 4096)}
	raw, err = proto.Marshal(draft)
	if err != nil || DecodeControl(raw, &v1.WasmReleaseDraft{}) != nil {
		t.Fatal("maximum draft refused", err)
	}
	draft.Payload = append(draft.Payload, 0)
	if CheckWasmReleaseDraft(draft) == nil {
		t.Fatal("large draft accepted")
	}
}
