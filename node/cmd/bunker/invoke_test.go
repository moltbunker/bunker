package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
)

func TestInvocationArguments(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"invoke", "search", "x"},
		{"invoke", "document", "--id", "q1"},
		{"invoke", "search", "x", "--id", ".bad"},
		{"invoke", "search", "x", "--id", strings.Repeat("q", 129)},
		{"invoke", "search", "\xff", "--id", "q1"},
		{"invoke", "search", strings.Repeat("q", paper.MaxInput+1), "--id", "q1"},
		{"invoke", "document", privateMarker, "--id", "q1"},
		{"invoke", "file", privateMarker, "--id", "q1"},
		{"invoke", "search", "x", "--id", "q1", "--generation", "0"},
		{"invoke", "search", "x", "--id", "q1", "--generation", ""},
		{"invoke", "search", "x", "--id", "q1", "--worker", privateMarker},
		{"cancel-invocation", "q1"},
		{"cancel-invocation", "q1", "--generation", "01"},
		{"cancel-invocation", "q1", "--generation", "18446744073709551616"},
		{"cancel-invocation", "q/1", "--generation", "1"},
		{"cancel-invocation", "q1", "--generation", "1", "--id", "q2"},
	} {
		controlFailure(t, t.Context(), nil, errArguments, append(args, "--profile", dir)...)
	}
}

func TestInvocationResponse(t *testing.T) {
	const generation = 1<<53 + 1
	fresh := func() *pb.InvokeResponse {
		digest, _ := hex.DecodeString(paper.ComponentSHA256)
		return &pb.InvokeResponse{RequestId: "q1", Generation: generation, ComponentSha256: digest, Reply: []byte{}}
	}
	var out bytes.Buffer
	write := func(reply *pb.InvokeResponse) error {
		out.Reset()
		return writeInvocation(json.NewEncoder(&out), "q1", generation, "search", reply)
	}
	if err := write(fresh()); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]string
	if json.Unmarshal(out.Bytes(), &decoded) != nil || len(decoded) != 4 || decoded["generation"] != "9007199254740993" || decoded["request_id"] != "q1" || decoded["component_sha256"] != paper.ComponentSHA256 || decoded["reply"] != "" {
		t.Fatal("wrong invocation receipt")
	}
	if write(nil) != errReply || out.Len() != 0 {
		t.Fatal("missing response accepted")
	}
	for _, change := range []func(*pb.InvokeResponse){
		func(r *pb.InvokeResponse) { r.RequestId = "another" },
		func(r *pb.InvokeResponse) { r.Generation++ },
		func(r *pb.InvokeResponse) { r.ComponentSha256[0] ^= 1 },
		func(r *pb.InvokeResponse) { r.Reply = nil },
		func(r *pb.InvokeResponse) { r.Reply = []byte(privateMarker) },
		func(r *pb.InvokeResponse) { r.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
	} {
		r := fresh()
		change(r)
		if write(r) != errReply || out.Len() != 0 {
			t.Fatal("malformed response exposed")
		}
	}
}
