package rpc

import (
	"bytes"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestActivityCodec(t *testing.T) {
	status := &v1.Status{Major: Major, Profile: strings.Repeat("a", 64), Generation: 9007199254740993, Cursor: 9,
		State: v1.Status_STATE_READY, ActiveJobs: 3, ConnectedPeers: 1, Capabilities: 15}
	record := &v1.Activity{Status: status, ReservedSlots: 2}
	old, err := proto.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	codec := controlCodec{}
	encoded, err := codec.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	defer encoded.Free()
	raw := encoded.Materialize()
	if !bytes.Contains(raw, old) {
		t.Fatal("nested status changed")
	}
	dst := &v1.Activity{}
	if err := DecodeControl(raw, dst); err != nil || !proto.Equal(dst, record) {
		t.Fatal(err)
	}
	reject := func(b []byte) {
		t.Helper()
		if err := DecodeControl(b, dst); err == nil || !proto.Equal(dst, record) {
			t.Fatal("accepted invalid activity or mutated last snapshot", err)
		}
	}
	reject(old)
	reject(append(bytes.Clone(raw), 16, 2))
	reject(append(bytes.Clone(raw), 0x20, 1)) // unknown field 4
	reject(append(bytes.Clone(raw), 0x18, 0))
	reject(append(bytes.Clone(raw), 0x18, 1, 0x18, 1))
	var opted v1.Activity
	if err := DecodeControl(append(bytes.Clone(raw), 0x18, 1), &opted); err != nil || !opted.LocalPaper {
		t.Fatal("lost explicit local paper consent", err)
	}
	reject(append(bytes.Clone(raw[:len(raw)-1]), 0x82, 0))
	if err := DecodeControl(raw, &v1.Status{}); err == nil {
		t.Fatal("legacy type accepted activity")
	}
	for _, change := range []func(*v1.Activity){
		func(a *v1.Activity) { a.Status = nil },
		func(a *v1.Activity) { a.Status.Major = Major + 1 },
		func(a *v1.Activity) { a.Status.Profile = "" },
		func(a *v1.Activity) { a.Status.Generation = 0 },
		func(a *v1.Activity) { a.Status.Capabilities = 512 },
		func(a *v1.Activity) { a.LocalPaper = true; a.Status.Capabilities = 511 },
		func(a *v1.Activity) { a.LocalPaper = true; a.Status.State = v1.Status_STATE_DRAINING },
		func(a *v1.Activity) { a.Status.State = 99 },
		func(a *v1.Activity) { a.Status.ProtoReflect().SetUnknown([]byte{72, 1}) },
		func(a *v1.Activity) { a.ReservedSlots = 4 },
		func(a *v1.Activity) { a.ReservedSlots = 257; a.Status.ActiveJobs = 257 },
	} {
		bad := proto.Clone(record).(*v1.Activity)
		change(bad)
		if b, err := codec.Marshal(bad); err == nil {
			b.Free()
			t.Fatal("sent invalid activity")
		}
		encoded, err := proto.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		reject(encoded)
	}
	for _, n := range []uint32{0, 256} {
		record.ReservedSlots = n
		status.ActiveJobs = n
		b, err := codec.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		err = codec.Unmarshal(b, dst)
		b.Free()
		if err != nil || !proto.Equal(dst, record) {
			t.Fatal("boundary", n, err)
		}
	}
}
