package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/buildinfo"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"
)

func publicQueryArgs(t *testing.T) []string {
	t.Helper()
	uri := "bunker://" + strings.Repeat("ab", 32) + "/paper-index@" + strings.Repeat("cd", 32)
	return []string{"query-public", uri, "search", privateMarker, "--public", "--activation", strings.Repeat("ef", 32),
		"--profile", t.TempDir(), "--id", "query-1"}
}

func TestPublicQueryTimeout(t *testing.T) {
	root := &cobra.Command{Use: "bunker"}
	addControl(root)
	for _, cmd := range root.Commands() {
		want := 5 * time.Second
		if cmd.Name() == "query-public" || cmd.Name() == "reserve-placement" || cmd.Name() == "prepare-launch" || cmd.Name() == "commit-launch" {
			want = 15 * time.Second
		}
		if got, err := cmd.Flags().GetDuration("timeout"); err != nil || got != want {
			t.Fatalf("%s timeout = %v, %v, want %v", cmd.Name(), got, err, want)
		}
	}
	cmd, _, err := root.Find([]string{"query-public"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.ParseFlags([]string{"--timeout", "250ms"}); err != nil {
		t.Fatal(err)
	}
	if got, err := cmd.Flags().GetDuration("timeout"); err != nil || got != 250*time.Millisecond {
		t.Fatalf("shorter deadline = %v, %v", got, err)
	}
}

func TestPublicQueryRequiresConsentAndOneSetOfPins(t *testing.T) {
	args := publicQueryArgs(t)
	reject := func(call []string) {
		t.Helper()
		controlFailure(t, t.Context(), nil, errArguments, call...)
	}
	controlFailure(t, t.Context(), nil, errPublicConsent, slices.Delete(slices.Clone(args), 4, 5)...)
	for _, flag := range []string{"--public=false", "--public=1", "--public=", "--public=" + privateMarker} {
		call := slices.Clone(args)
		call[4] = flag
		reject(call)
	}
	reject(append(slices.Clone(args), "--public"))
	for i := 5; i < len(args); i += 2 {
		reject(slices.Delete(slices.Clone(args), i, i+2))
		reject(append(slices.Clone(args), args[i:i+2]...))
	}
	for _, value := range []string{"0", "01", "-1", "+1", "", "18446744073709551616"} {
		reject(append(slices.Clone(args), "--generation", value))
	}
	reject(append(slices.Clone(args), "--generation", "1", "--generation", "2"))
	reject(append(slices.Clone(args), "--endpoint", privateMarker))
	reject(append(slices.Clone(args), privateMarker))
	reject(slices.Delete(slices.Clone(args), 3, 4))
	for index, invalid := range map[int][]string{
		1: {privateMarker, strings.Split(args[1], "@")[0], strings.ToUpper(args[1]), args[1] + "?x=" + privateMarker,
			strings.Replace(args[1], "paper-index", "%70aper-index", 1),
			strings.Replace(args[1], strings.Repeat("ab", 32), strings.Repeat("00", 32), 1),
			strings.Replace(args[1], strings.Repeat("cd", 32), strings.Repeat("00", 32), 1)},
		2:  {"document", "control", "/search", "SEARCH"},
		3:  {"\xff", strings.Repeat("x", paper.MaxInput+1)},
		6:  {"", privateMarker, strings.Repeat("EF", 32), strings.Repeat("cd", 32), strings.Repeat("0", 64), strings.Repeat("e", 63)},
		8:  {"", privateMarker, args[8] + "/../other"},
		10: {"", ".bad", "bad/id", strings.Repeat("q", 129)},
	} {
		for _, value := range invalid {
			call := slices.Clone(args)
			call[index] = value
			reject(call)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	controlFailure(t, ctx, nil, context.Canceled, args...)
}

func TestPublicQueryArgumentsReachOnlyLocalDaemon(t *testing.T) {
	args := publicQueryArgs(t)
	for _, call := range [][]string{
		args,
		append(slices.Clone(args), "--generation", "9007199254740993"),
		append(slices.Clone(args[4:]), "--", args[1], "search", "--"+privateMarker),
		append(slices.Clone(args[4:]), args[1], "document", "p002"),
	} {
		if call[0] != "query-public" {
			call = append([]string{"query-public"}, call...)
		}
		root := buildinfo.Command("bunker", "")
		addControl(root)
		root.SetArgs(call)
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		// The disposable profile has no socket or credentials. Correctly
		// parsed public arguments must reach the authenticated dial boundary.
		err := root.ExecuteContext(t.Context())
		if err == nil || err.Error() != controlError(api.ErrLocal).Error() || out.Len() != 0 {
			t.Fatal("valid query failed before local dial or exposed input")
		}
	}
}

func TestPublicQueryWireAndBoundResponse(t *testing.T) {
	args := publicQueryArgs(t)
	options := controlOptions{public: true, activation: args[6]}
	dest, err := options.publicDestination(args[1])
	if err != nil {
		t.Fatal(err)
	}
	const generation = 1<<53 + 1
	header := &pb.Header{Profile: "lab", Major: rpc.Major, RequestId: args[10]}
	for _, tc := range []struct {
		name, input, answer string
		route               pb.InvokeRequest_Route
	}{
		{"search", privateMarker, "p002\np003", pb.InvokeRequest_ROUTE_SEARCH},
		{"search", "", "", pb.InvokeRequest_ROUTE_SEARCH},
		{"document", "p002", "Encrypted search", pb.InvokeRequest_ROUTE_DOCUMENT},
	} {
		request := dest.request(header, generation, tc.route, tc.input)
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		var got pb.QueryPublicRequest
		if err := rpc.DecodeControl(raw, &got); err != nil || !proto.Equal(got.Header, header) ||
			got.Uri != args[1] || got.Route != tc.route || got.Generation != generation || string(got.Payload) != tc.input ||
			!bytes.Equal(got.ActivationSha256, bytes.Repeat([]byte{0xef}, 32)) {
			t.Fatal("query binding lost in the control message", err)
		}
		response := &pb.QueryPublicResponse{RequestId: header.RequestId, Generation: generation,
			ReleaseSha256: bytes.Repeat([]byte{0xcd}, 32), ActivationSha256: bytes.Repeat([]byte{0xef}, 32), Reply: []byte(tc.answer)}
		raw, err = proto.MarshalOptions{Deterministic: true}.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		var reply pb.QueryPublicResponse
		if err := rpc.DecodeControl(raw, &reply); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := dest.write(json.NewEncoder(&out), header.RequestId, generation, tc.name, &reply); err != nil {
			t.Fatal(err)
		}
		var fields map[string]string
		want := map[string]string{"request_id": header.RequestId, "generation": "9007199254740993", "release_sha256": strings.Repeat("cd", 32),
			"activation_sha256": args[6], "reply": tc.answer}
		if json.Unmarshal(out.Bytes(), &fields) != nil || !maps.Equal(fields, want) || strings.Contains(out.String(), privateMarker) {
			t.Fatal("unexpected response projection")
		}
	}
}

func TestPublicQueryRejectsMismatchedOrMalformedReplies(t *testing.T) {
	args := publicQueryArgs(t)
	options := controlOptions{public: true, activation: args[6]}
	dest, err := options.publicDestination(args[1])
	if err != nil {
		t.Fatal(err)
	}
	reject := func(route string, reply *pb.QueryPublicResponse) {
		t.Helper()
		var out bytes.Buffer
		if !errors.Is(dest.write(json.NewEncoder(&out), args[10], 42, route, reply), errReply) || out.Len() != 0 {
			t.Fatal("invalid daemon response accepted or exposed")
		}
	}
	reject("search", nil)
	for _, change := range []func(*pb.QueryPublicResponse){
		func(r *pb.QueryPublicResponse) { r.RequestId = privateMarker },
		func(r *pb.QueryPublicResponse) { r.Generation++ },
		func(r *pb.QueryPublicResponse) { r.ReleaseSha256[0] ^= 1 },
		func(r *pb.QueryPublicResponse) { r.ActivationSha256[0] ^= 1 },
		func(r *pb.QueryPublicResponse) { r.ReleaseSha256 = r.ReleaseSha256[:31] },
		func(r *pb.QueryPublicResponse) { r.ActivationSha256 = nil },
		func(r *pb.QueryPublicResponse) { r.Reply = nil },
		func(r *pb.QueryPublicResponse) { r.Reply = []byte(privateMarker) },
		func(r *pb.QueryPublicResponse) { r.Reply = []byte("p002\np001") },
		func(r *pb.QueryPublicResponse) { r.Reply = []byte{0xff} },
		func(r *pb.QueryPublicResponse) { r.Reply = make([]byte, paper.MaxReply+1) },
		func(r *pb.QueryPublicResponse) { r.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
	} {
		r := &pb.QueryPublicResponse{RequestId: args[10], Generation: 42, ReleaseSha256: bytes.Clone(dest.release[:]),
			ActivationSha256: bytes.Clone(dest.activation[:]), Reply: []byte("p001")}
		change(r)
		reject("search", r)
	}
	reject("document", &pb.QueryPublicResponse{RequestId: args[10], Generation: 42, ReleaseSha256: dest.release[:],
		ActivationSha256: dest.activation[:], Reply: []byte("p001\np002")})
}
