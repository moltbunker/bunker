package rpc

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestLaunchCodec(t *testing.T) {
	pin := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	p := &v1.PrepareLaunchRequest{Header: controlHeader(), Generation: 1<<53 + 1,
		DeploymentId: "dep-" + strings.Repeat("c", 32), SelectionSha256: pin(1)}
	packet := &v1.PrepareLaunchResponse{RequestId: p.Header.RequestId, Generation: p.Generation,
		DeploymentId: p.DeploymentId, SelectionSha256: pin(1), ActivationSha256: pin(2), Packet: make([]byte, 32768)}
	c := &v1.CommitLaunchRequest{Header: controlHeader(), Generation: p.Generation, DeploymentId: p.DeploymentId,
		SelectionSha256: pin(1), ActivationSha256: pin(2), ActivationApproval: make([]byte, 4096)}
	digest := sha256.Sum256(c.ActivationApproval)
	confirmation := &v1.CommitLaunchResponse{RequestId: c.Header.RequestId, Generation: c.Generation,
		DeploymentId: c.DeploymentId, SelectionSha256: pin(1), ActivationSha256: pin(2), ApprovalSha256: digest[:]}
	handoverPrepare := proto.Clone(p).(*v1.PrepareLaunchRequest)
	handoverPrepare.Standby = true
	handoverCommit := proto.Clone(c).(*v1.CommitLaunchRequest)
	handoverCommit.Standby = true
	checkStandbyEncoding(t, p, handoverPrepare, 5)
	checkStandbyEncoding(t, c, handoverCommit, 7)
	codec := controlCodec{}
	for _, good := range []proto.Message{p, handoverPrepare, packet, c, handoverCommit, confirmation} {
		raw, err := codec.Marshal(good)
		if err != nil {
			t.Fatal(err)
		}
		dst := good.ProtoReflect().New().Interface()
		err = codec.Unmarshal(raw, dst)
		raw.Free()
		if err != nil || !proto.Equal(good, dst) {
			t.Fatal("wire round trip", err)
		}
		// Appending the entire message duplicates the first singular field.
		b, err := proto.Marshal(good)
		if err != nil || DecodeControl(append(b, b...), dst) == nil || !proto.Equal(good, dst) {
			t.Fatal("duplicate field or destination modified")
		}
		bad := proto.Clone(good)
		bad.ProtoReflect().SetUnknown([]byte{0x78, 1})
		rejectLaunch(t, good, bad)
		fields := good.ProtoReflect().Descriptor().Fields()
		for i := 0; i < fields.Len(); i++ {
			// A missing opt-in is the fixed placement. The daemon must
			// compare this choice with its locked profile before acting.
			if fields.Get(i).Name() == "standby" {
				continue
			}
			bad := proto.Clone(good)
			bad.ProtoReflect().Clear(fields.Get(i))
			rejectLaunch(t, good, bad)
		}
	}
	for _, change := range []func(*v1.CommitLaunchRequest){
		func(q *v1.CommitLaunchRequest) { q.Header.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
		func(q *v1.CommitLaunchRequest) { q.DeploymentId = strings.ToUpper(q.DeploymentId) },
		func(q *v1.CommitLaunchRequest) { q.SelectionSha256 = pin(0) },
		func(q *v1.CommitLaunchRequest) { q.ActivationSha256 = pin(1) },
		func(q *v1.CommitLaunchRequest) { q.ActivationSha256 = pin(2)[:31] },
		func(q *v1.CommitLaunchRequest) { q.ActivationApproval = make([]byte, 4097) },
	} {
		q := proto.Clone(c).(*v1.CommitLaunchRequest)
		change(q)
		rejectLaunch(t, c, q)
	}
	for _, change := range []func(*v1.PrepareLaunchResponse){
		func(r *v1.PrepareLaunchResponse) { r.ActivationSha256 = pin(0) },
		func(r *v1.PrepareLaunchResponse) { r.ActivationSha256 = pin(1) },
		func(r *v1.PrepareLaunchResponse) { r.Packet = make([]byte, 32769) },
	} {
		r := proto.Clone(packet).(*v1.PrepareLaunchResponse)
		change(r)
		rejectLaunch(t, packet, r)
	}
	for _, invalid := range [][]byte{pin(0), pin(1), pin(2), pin(3)[:31]} {
		r := proto.Clone(confirmation).(*v1.CommitLaunchResponse)
		r.ApprovalSha256 = invalid
		rejectLaunch(t, confirmation, r)
	}
	if CheckPreparedLaunch(p, packet) != nil || CheckPreparedLaunch(p, nil) == nil || CheckPreparedLaunch(nil, packet) == nil ||
		CheckCommittedLaunch(c, confirmation) != nil || CheckCommittedLaunch(c, nil) == nil || CheckCommittedLaunch(nil, confirmation) == nil {
		t.Fatal("request and reply required")
	}
	for _, change := range []func(*v1.CommitLaunchResponse){
		func(r *v1.CommitLaunchResponse) { r.RequestId += "x" },
		func(r *v1.CommitLaunchResponse) { r.Generation-- },
		func(r *v1.CommitLaunchResponse) { r.DeploymentId = "dep-" + strings.Repeat("d", 32) },
		func(r *v1.CommitLaunchResponse) { r.SelectionSha256 = pin(3) },
		func(r *v1.CommitLaunchResponse) { r.ActivationSha256 = pin(4) },
		func(r *v1.CommitLaunchResponse) { r.ApprovalSha256 = pin(5) },
	} {
		r := proto.Clone(confirmation).(*v1.CommitLaunchResponse)
		change(r)
		if CheckCommittedLaunch(c, r) == nil {
			t.Fatal("unbound confirmation")
		}
	}
	p.SelectionSha256 = pin(3)
	c.ActivationApproval[0]++
	if CheckPreparedLaunch(p, packet) == nil || CheckCommittedLaunch(c, confirmation) == nil {
		t.Fatal("request substitution")
	}
}

func rejectLaunch(t *testing.T, good, bad proto.Message) {
	t.Helper()
	if raw, err := (controlCodec{}).Marshal(bad); err == nil {
		raw.Free()
		t.Fatal("sent invalid launch message")
	}
	b, err := proto.Marshal(bad)
	dst := proto.Clone(good)
	if err != nil {
		t.Fatal(err)
	}
	err = DecodeControl(b, dst)
	if err == nil || !proto.Equal(good, dst) {
		t.Fatal("accepted invalid launch message or modified destination")
	}
	switch v := bad.(type) {
	case *v1.PrepareLaunchResponse:
		if len(v.Packet) > 32768 && err != ErrSize {
			t.Fatal("packet not rejected before decoding")
		}
	case *v1.CommitLaunchRequest:
		if len(v.ActivationApproval) > 4096 && err != ErrSize {
			t.Fatal("approval not rejected before decoding")
		}
	}
}
