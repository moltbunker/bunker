package api

import (
	"bytes"
	"context"
	"testing"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestPaperControlRoles(t *testing.T) {
	f := authSetup(t)
	raw := []byte{1}
	p := &v1.PaperReleasePin{Network: "research", Manifest: raw, Approval: raw, Owner: agentPin(1), Agent: agentPin(2), Release: agentPin(3), Generation: 1}
	x := &v1.PaperSources{Public: true, Manifest: raw, Index: raw, Lib: raw, TemplateRoot: "/src", Cache: "/cache", Generation: 1, Owner: p.Owner, Audience: agentPin(4), Builder: agentPin(5),
		Image: agentPin(6), Toolchain: agentPin(7), Packer: agentPin(8), Harness: agentPin(9)}
	packet := &v1.PaperBuildPacket{Source: x, Agent: p.Agent, Author: agentPin(10), Review: agentPin(11), Head: agentPin(12), Proposal: raw}
	media := &v1.BuilderMedia{Root: "/media", Base: agentPin(13), Kernel: agentPin(14), Host: agentPin(15), Inventory: agentPin(16)}
	apply := &v1.ApplyPaperBuildRequest{Header: f.header(), Packet: packet, Action: "checkpoint"}
	for _, tc := range []struct {
		method string
		req    rpc.ControlRequest
	}{
		{v1.Control_ValidateManifest_FullMethodName, &v1.ValidateManifestRequest{Header: f.header(), Manifest: raw}},
		{v1.Control_VerifyPlan_FullMethodName, &v1.VerifyPlanRequest{Header: f.header(), Manifest: raw, Network: p.Network, Owner: p.Owner, Approval: raw}},
		{v1.Control_VerifyActivation_FullMethodName, &v1.VerifyActivationRequest{Header: f.header(), Pin: p, Activation: agentPin(17), Approval: raw}},
		{v1.Control_VerifyRelease_FullMethodName, &v1.VerifyReleaseRequest{Header: f.header(), Pin: p, Chunk: raw, Size: 1}},
		{v1.Control_ReviewPaperBuild_FullMethodName, &v1.ReviewPaperBuildRequest{Header: f.header(), Source: x, Lifetime: 120}},
		{v1.Control_ProposePaperBuild_FullMethodName, &v1.ProposePaperBuildRequest{Header: f.header(), Review: packet.Review, Approval: raw}},
		{v1.Control_VerifyPaperBuild_FullMethodName, &v1.VerifyPaperBuildRequest{Header: f.header(), Packet: packet}},
		{v1.Control_MeasureBuilder_FullMethodName, &v1.MeasureBuilderRequest{Header: f.header(), Media: media}},
		{v1.Control_ApplyPaperBuild_FullMethodName, apply},
	} {
		if err := rpc.CheckRequest(tc.req); err != nil {
			t.Fatal(tc.method, err)
		}
		for _, maintenance := range []bool{false, true} {
			f.server.paperOnly = maintenance
			for _, role := range []string{"cli", "desktop"} {
				q := proto.Clone(tc.req).(rpc.ControlRequest)
				f.sign(t, role, tc.method, q)
				want := role == "cli" && maintenance == (tc.req == apply)
				if _, err := f.server.authorize(f.ctx, tc.method, q); (err == nil) != want {
					t.Fatal(tc.method, role, maintenance, err)
				}
				if _, err := f.server.authorize(f.ctx, tc.method, q); err == nil {
					t.Fatal("replayed control proof", tc.method)
				}
			}
		}
	}
	apply.Media = media
	if rpc.CheckRequest(apply) == nil {
		t.Fatal("checkpoint accepted qualification fields")
	}
	apply.Action = "qualify"
	if rpc.CheckRequest(apply) == nil {
		t.Fatal("qualification without directories")
	}
	apply.Output, apply.Workspace = "/out", "/builder"
	if err := rpc.CheckRequest(apply); err != nil {
		t.Fatal("valid qualification", err)
	}
	x.Public = false
	if rpc.CheckRequest(apply) == nil {
		t.Fatal("missing public consent")
	}
	x.Public = true
	x.TemplateRoot = "/src/../other"
	if rpc.CheckRequest(apply) == nil {
		t.Fatal("accepted directory alias")
	}
}

func TestPaperUploadBinding(t *testing.T) {
	var s paperSessions
	defer s.close()
	ctx := context.WithValue(t.Context(), callerKey{}, "a")
	part := &v1.VerifyReleaseRequest{Chunk: bytes.Repeat([]byte{1}, rpc.PaperChunk), Size: rpc.PaperChunk + 1, Pin: &v1.PaperReleasePin{Generation: 1}}
	_, id, err := s.appendComponent(ctx, part)
	if err != nil || len(id) != 32 {
		t.Fatal(err)
	}
	tail := &v1.VerifyReleaseRequest{Chunk: []byte{2}, Size: part.Size, Pin: part.Pin, Offset: rpc.PaperChunk, Upload: id}
	if _, _, err = s.appendComponent(context.WithValue(ctx, callerKey{}, "b"), tail); err == nil {
		t.Fatal("changed caller")
	}
	tail.Pin.Generation++
	if _, _, err = s.appendComponent(ctx, tail); err == nil {
		t.Fatal("changed pin")
	}
	tail.Pin.Generation--
	raw, id, err := s.appendComponent(ctx, tail)
	if err != nil || len(id) != 0 || len(raw) != rpc.PaperChunk+1 || raw[rpc.PaperChunk] != 2 {
		t.Fatal("attachment", err)
	}
	if _, _, err = s.appendComponent(ctx, tail); err == nil {
		t.Fatal("reused upload")
	}
	for i := 0; i < 4; i++ {
		if _, _, err = s.appendComponent(ctx, part); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err = s.appendComponent(ctx, part); err != full {
		t.Fatal("unbounded uploads")
	}
	s.close()
	if _, _, err = s.appendComponent(ctx, part); err == nil || len(s.uploads) != 0 {
		t.Fatal("accepted after shutdown")
	}
}
