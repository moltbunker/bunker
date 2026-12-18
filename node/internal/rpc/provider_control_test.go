package rpc

import (
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestProviderControlBinding(t *testing.T) {
	q := &v1.ProviderControlRequest{Header: &v1.Header{Major: Major, Profile: "local", RequestId: "request"}, Generation: 1<<53 + 1, Action: "save", Preset: "local", Revision: strings.Repeat("a", 64)}
	r := &v1.ProviderControlReply{Profile: "local", Generation: q.Generation, RequestId: "request", Action: "save", Preset: "local", State: "ready", Revision: strings.Repeat("b", 64)}
	if CheckProviderControl(q, r) != nil {
		t.Fatal("valid save rejected")
	}
	for _, change := range []func(*v1.ProviderControlRequest){
		func(v *v1.ProviderControlRequest) { v.Action = "read" },
		func(v *v1.ProviderControlRequest) { v.Action = "run" },
		func(v *v1.ProviderControlRequest) { v.Generation = 0 },
		func(v *v1.ProviderControlRequest) { v.Header.Nonce = []byte{1} },
		func(v *v1.ProviderControlRequest) { v.Revision = strings.ToUpper(v.Revision) },
		func(v *v1.ProviderControlRequest) { v.Preset = "custom" },
		func(v *v1.ProviderControlRequest) { v.ProtoReflect().SetUnknown([]byte{96, 1}) },
	} {
		v := proto.Clone(q).(*v1.ProviderControlRequest)
		change(v)
		if CheckRequest(v) == nil {
			t.Fatal("invalid request accepted")
		}
	}
	for _, change := range []func(*v1.ProviderControlReply){
		func(v *v1.ProviderControlReply) { v.Profile = "other" },
		func(v *v1.ProviderControlReply) { v.Generation-- },
		func(v *v1.ProviderControlReply) { v.RequestId = "other" },
		func(v *v1.ProviderControlReply) { v.Action = "read" },
		func(v *v1.ProviderControlReply) { v.Preset = "standard" },
		func(v *v1.ProviderControlReply) { v.Revision = q.Revision },
		func(v *v1.ProviderControlReply) { v.State = "profile_busy" },
		func(v *v1.ProviderControlReply) { v.StorageBytes = 29083 },
		func(v *v1.ProviderControlReply) { v.ProtoReflect().SetUnknown([]byte{96, 1}) },
	} {
		v := proto.Clone(r).(*v1.ProviderControlReply)
		change(v)
		if CheckProviderControl(q, v) == nil {
			t.Fatal("unbound reply accepted")
		}
	}
	q.Action, q.Preset, q.Revision = "check", "", ""
	r.Action, r.Preset, r.Revision, r.State = "check", "", "", "passed"
	for _, bytes := range []uint64{0, 29082, 29083, 256 << 20, 256<<20 + 1} {
		r.StorageBytes = bytes
		if (CheckProviderControl(q, r) == nil) != (bytes >= 29083 && bytes <= 256<<20) {
			t.Fatal("wrong capacity bound", bytes)
		}
	}
}
