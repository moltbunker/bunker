package rpc

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestPublicRequestCodec(t *testing.T) {
	activation := bytes.Repeat([]byte{7}, 32)
	q := &v1.QueryPublicRequest{Header: controlHeader(), Generation: 9007199254740993, Uri: "bunker://" + strings.Repeat("ab", 32) + "/paper-index@" + strings.Repeat("cd", 32), Route: v1.InvokeRequest_ROUTE_SEARCH, ActivationSha256: activation, Payload: bytes.Repeat([]byte{1}, 262144)}
	r := &v1.QueryPublicResponse{RequestId: "id", Generation: q.Generation, ReleaseSha256: bytes.Repeat([]byte{0xcd}, 32), ActivationSha256: activation, Reply: []byte{}}
	codec := controlCodec{}
	for _, m := range []proto.Message{q, r} {
		raw, err := codec.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		dst := m.ProtoReflect().New().Interface()
		if err := codec.Unmarshal(raw, dst); err != nil || !proto.Equal(m, dst) {
			t.Fatal("request lost fields", err)
		}
		// Both messages use field 2 for the generation.
		if err := DecodeControl(append(raw.Materialize(), 16, 2), dst); !errors.Is(err, ErrControl) || !proto.Equal(m, dst) {
			t.Fatal("ambiguous generation", err)
		}
		raw.Free()
	}
	reject := func(m proto.Message) {
		t.Helper()
		if _, err := codec.Marshal(m); !errors.Is(err, ErrControl) {
			t.Fatal("sent invalid public record", err)
		}
		raw, _ := proto.Marshal(m)
		if err := DecodeControl(raw, m.ProtoReflect().New().Interface()); !errors.Is(err, ErrControl) {
			t.Fatal("received invalid public record", err)
		}
	}
	for _, change := range []func(*v1.QueryPublicRequest){
		func(x *v1.QueryPublicRequest) { x.ActivationSha256 = make([]byte, 32) },
		func(x *v1.QueryPublicRequest) { x.Route = 0 },
		func(x *v1.QueryPublicRequest) { x.Generation = 0 },
		func(x *v1.QueryPublicRequest) { x.Uri = strings.Repeat("a", 161) },
		func(x *v1.QueryPublicRequest) { x.Payload = append(x.Payload, 1) },
	} {
		bad := proto.Clone(q).(*v1.QueryPublicRequest)
		change(bad)
		reject(bad)
	}
	for _, change := range []func(*v1.QueryPublicResponse){
		func(x *v1.QueryPublicResponse) { x.RequestId = "/invalid" },
		func(x *v1.QueryPublicResponse) { x.Generation = 0 },
		func(x *v1.QueryPublicResponse) { x.ActivationSha256 = x.ReleaseSha256 },
		func(x *v1.QueryPublicResponse) { x.ReleaseSha256 = nil },
		func(x *v1.QueryPublicResponse) { x.Reply = nil },
		func(x *v1.QueryPublicResponse) { x.Reply = make([]byte, 65537) },
	} {
		bad := proto.Clone(r).(*v1.QueryPublicResponse)
		change(bad)
		reject(bad)
	}
}
