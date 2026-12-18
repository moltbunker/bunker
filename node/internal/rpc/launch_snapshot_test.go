package rpc

import (
	"bytes"
	"errors"
	"testing"
	"time"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestLaunchSnapshotBindingAndExpiry(t *testing.T) {
	codec := controlCodec{}
	req := &v1.LaunchSnapshotRequest{Header: controlHeader(), Generation: 1<<53 + 1}
	req.Header.Nonce, req.Header.Proof = make([]byte, 32), make([]byte, 32)
	now := time.Now()
	reply := &v1.LaunchSnapshot{RequestId: req.Header.RequestId, Generation: req.Generation, Deployment: preparedDeployment(now)}
	reply.Deployment.ApprovalSha256 = bytes.Repeat([]byte{5}, 32)
	for _, m := range []proto.Message{req, reply} {
		buf, err := codec.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		dst := m.ProtoReflect().New().Interface()
		err = codec.Unmarshal(buf, dst)
		buf.Free()
		if err != nil || !proto.Equal(m, dst) {
			t.Fatal("snapshot changed on wire", err)
		}
	}
	if got, err := CheckLaunchSnapshot(req, reply, now); err != nil || !proto.Equal(got, reply) {
		t.Fatal("valid snapshot rejected", err)
	}
	wrong := proto.Clone(req).(*v1.LaunchSnapshotRequest)
	wrong.Generation++
	if got, err := CheckLaunchSnapshot(wrong, reply, now); got != nil || err == nil {
		t.Fatal("accepted another boot")
	}
	wrong.Generation = req.Generation
	wrong.Header.RequestId = "other"
	if got, err := CheckLaunchSnapshot(wrong, reply, now); got != nil || err == nil {
		t.Fatal("accepted another request")
	}
	reply.Deployment.ValidUntilMs = now.UnixMilli()
	valid, err := CheckLaunchSnapshot(req, reply, now)
	if err != nil || valid.Deployment.Ready != 0 || valid.Deployment.RetainedRemote != 0 || valid.Deployment.ValidUntilMs != 0 ||
		!bytes.Equal(valid.Deployment.ApprovalSha256, reply.Deployment.ApprovalSha256) {
		t.Fatal("exposed stale counts or lost approval", err)
	}
	raw, err := proto.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	var decoded v1.LaunchSnapshot
	if err = DecodeControl(raw, &decoded); err != nil || !proto.Equal(&decoded, valid) {
		t.Fatal("exposed stale claims on decode", err)
	}
	buf, err := codec.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Free()
	want, err := proto.Marshal(valid)
	if err != nil || !bytes.Equal(buf.Materialize(), want) || reply.Deployment.Ready != 2 {
		t.Fatal("transmitted stale claims or mutated input", err)
	}
}

func TestLaunchSnapshotWireRejections(t *testing.T) {
	codec := controlCodec{}
	for _, dst := range []proto.Message{&v1.LaunchSnapshotRequest{}, &v1.LaunchSnapshot{}} {
		if err := DecodeControl(make([]byte, 513), dst); !errors.Is(err, ErrSize) {
			t.Fatal("oversized snapshot accepted", err)
		}
		if err := codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(make([]byte, 512)), mem.SliceBuffer{1}}, dst); !errors.Is(err, ErrSize) {
			t.Fatal("fragmented oversized snapshot accepted", err)
		}
	}
	h := controlHeader()
	h.Nonce = make([]byte, 32)
	d := preparedDeployment(time.Now())
	cancelled := &v1.Deployment{DeploymentId: d.DeploymentId, Revision: 5, PlanSha256: d.PlanSha256, Phase: "cancelled"}
	bad := proto.Clone(d).(*v1.Deployment)
	bad.RetainedRemote = 3
	for _, m := range []proto.Message{
		&v1.LaunchSnapshotRequest{Header: h, Generation: 1},
		&v1.LaunchSnapshotRequest{Header: controlHeader()},
		&v1.LaunchSnapshot{RequestId: "id", Deployment: d},
		&v1.LaunchSnapshot{RequestId: "?", Generation: 1, Deployment: d},
		&v1.LaunchSnapshot{RequestId: "id", Generation: 1},
		&v1.LaunchSnapshot{RequestId: "id", Generation: 1, Deployment: cancelled},
		&v1.LaunchSnapshot{RequestId: "id", Generation: 1, Deployment: bad},
	} {
		if _, err := codec.Marshal(m); err == nil {
			t.Fatal("encoded malformed snapshot")
		}
		raw, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if DecodeControl(raw, m.ProtoReflect().New().Interface()) == nil {
			t.Fatal("decoded malformed snapshot")
		}
	}
	prefix, err := proto.Marshal(&v1.LaunchSnapshot{RequestId: "id", Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(b []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(bytes.Clone(prefix), 3, protowire.BytesType), b)
	}
	for _, raw := range [][]byte{
		wrap(append(bytes.Clone(body), 11<<3, 1)),
		wrap(append(bytes.Clone(body), 12<<3, 1)),
		append(wrap(body), 3<<3|2, 0),
	} {
		out := &v1.LaunchSnapshot{RequestId: "untouched"}
		if err := DecodeControl(raw, out); err == nil || out.RequestId != "untouched" {
			t.Fatal("accepted duplicate or unknown field")
		}
	}
	request, err := proto.Marshal(&v1.LaunchSnapshotRequest{Header: controlHeader(), Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err = DecodeControl(append(request, 3<<3|2, 1, 'x'), &v1.LaunchSnapshotRequest{}); !errors.Is(err, ErrUnknown) {
		t.Fatal("accepted caller-supplied selector", err)
	}
}
