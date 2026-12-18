package rpc

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"

	"bunker.local/node/internal/harness"
	pb "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestHarnessWire(t *testing.T) {
	const id = "abcdef0123456789"
	empty := ""
	for _, q := range []*pb.HarnessRequest{
		{Operation: "capabilities"},
		{Operation: "build", OperationId: id, Source: strings.Repeat("<", 65536), Language: "c", Route: "test", Input: proto.String(strings.Repeat("<", 1024)), Expected: proto.String(strings.Repeat(">", 65536))},
		{Operation: "test", OperationId: id, Component: agentPin(1), Input: &empty},
		{Operation: "deploy", OperationId: id, Component: agentPin(1)},
		{Operation: "resume", OperationId: id, Component: agentPin(1)},
		{Operation: "status", OperationId: id},
		{Operation: "query", OperationId: id, Release: agentPin(1), Input: &empty},
		{Operation: "stop", OperationId: id, Release: agentPin(1)},
	} {
		q.Header = &pb.Header{Major: Major, Profile: "lab", RequestId: "operation"}
		raw, err := proto.Marshal(q)
		var got pb.HarnessRequest
		if err != nil || DecodeControl(raw, &got) != nil || !proto.Equal(q, &got) {
			t.Fatal(q.Operation, "roundtrip", err)
		}
		r, err := HarnessInput(&got)
		if err != nil || r.Operation != q.Operation || r.ID != q.OperationId {
			t.Fatal("mismatched operation")
		}
		q.Release = make([]byte, 32)
		if CheckRequest(q) == nil {
			t.Fatal("zero commitment")
		}
	}
	q := &pb.HarnessRequest{Header: &pb.Header{Major: Major, Profile: "lab", RequestId: "operation"}, Operation: "build", OperationId: id, Language: "c", Route: "shift", Source: "xyz", Input: &empty, Expected: &empty}
	for name, change := range map[string]func(*pb.HarnessRequest){
		"path":             func(x *pb.HarnessRequest) { x.OperationId = "../../unsafe" },
		"missing_input":    func(x *pb.HarnessRequest) { x.Input = nil },
		"missing_expected": func(x *pb.HarnessRequest) { x.Expected = nil },
		"extra":            func(x *pb.HarnessRequest) { x.Component = agentPin(5) },
		"too_long":         func(x *pb.HarnessRequest) { x.Source = strings.Repeat("a", 65537) },
		"operation":        func(x *pb.HarnessRequest) { x.Operation = "sign" },
		"unsupported":      func(x *pb.HarnessRequest) { x.Language = "shell" },
	} {
		v := proto.Clone(q).(*pb.HarnessRequest)
		change(v)
		if CheckRequest(v) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	r := &pb.HarnessReply{RequestId: "operation", Operation: "capabilities", Phase: "capabilities", State: "succeeded", Languages: harness.Languages(), Scope: HarnessScope}
	r.Languages = append(r.Languages, "c")
	raw, _ := proto.Marshal(r)
	if !errors.Is(DecodeControl(raw, &pb.HarnessReply{}), ErrSize) {
		t.Fatal("extra recipe")
	}
	reply := strings.Repeat("x", 65536)
	h := sha256.Sum256([]byte(reply))
	r = &pb.HarnessReply{RequestId: "operation", Operation: "test", OperationId: id, Phase: "test", State: "succeeded", Reply: &reply, ReplyHash: h[:]}
	raw, _ = proto.Marshal(r)
	if DecodeControl(raw, &pb.HarnessReply{}) != nil {
		t.Fatal("maximum reply rejected")
	}
	r.ReplyHash[0]++
	if CheckHarnessReply(r) == nil {
		t.Fatal("unbound reply")
	}
}
