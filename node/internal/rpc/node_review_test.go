package rpc

import (
	"bytes"
	"math"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func TestNodeReviewCodec(t *testing.T) {
	original := &v1.NodeReview{
		Profile: strings.Repeat("x", 64), Generation: math.MaxUint64,
		NetworkEnabled: true, Connections: 2, Failed: 1<<53 + 1, Rejected: math.MaxUint64,
		PaperEnabled: true, Strikes: 253, Quarantined: 3, Agents: 16,
		Pending: 1, Queued: 100, Uncertain: 3, Completed: 152,
		Grants: []*v1.GrantStatus{
			{Binding: "email-send", State: "current", Expires: 1<<53 + 1},
			{Binding: "repository-read", State: "future", Expires: math.MaxInt64},
			{Binding: "model-complete", State: "expired", Expires: 1},
		},
	}
	for i := range 16 {
		original.Releases = append(original.Releases, &v1.ReleaseEvent{
			Network: strings.Repeat("a", 63), Agent: bytes.Repeat([]byte{byte(i + 1)}, 32),
			Generation: math.MaxInt64, Digest: bytes.Repeat([]byte{byte(32 + i)}, 32),
			Kind: []string{"activated", "approved", "imported", "revoked"}[i%4],
		})
	}
	codec := controlCodec{}
	encoded, err := codec.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	defer encoded.Free()
	raw := encoded.Materialize()
	got := new(v1.NodeReview)
	if err := DecodeControl(raw, got); err != nil || !proto.Equal(got, original) {
		t.Fatal("review round-trip", err)
	}
	reject := func(raw []byte) {
		t.Helper()
		if err := DecodeControl(raw, got); err == nil || !proto.Equal(got, original) {
			t.Fatal("accepted malformed review or modified prior result")
		}
	}
	reject(make([]byte, 4097))
	reject(append(bytes.Clone(raw), 0x80, 0x01, 1)) // duplicate completed
	reject(append(bytes.Clone(raw), 0x88, 0x01, 1)) // unknown
	reject(raw[:len(raw)-1])
	for i, mutate := range []func(*v1.NodeReview){
		func(s *v1.NodeReview) { s.Profile = "bad/profile" },
		func(s *v1.NodeReview) { s.Generation = 0 },
		func(s *v1.NodeReview) { s.NetworkEnabled = false },
		func(s *v1.NodeReview) { s.PaperEnabled = false },
		func(s *v1.NodeReview) { s.Strikes = math.MaxUint32 },
		func(s *v1.NodeReview) { s.Completed = math.MaxUint32 },
		func(s *v1.NodeReview) { s.Pending++ },
		func(s *v1.NodeReview) { s.Agents-- },
		func(s *v1.NodeReview) { s.Releases = nil },
		func(s *v1.NodeReview) { s.Releases = append(s.Releases, s.Releases[0]) },
		func(s *v1.NodeReview) { s.Releases[0] = nil },
		func(s *v1.NodeReview) { s.Releases[0].Network = "bad network" },
		func(s *v1.NodeReview) { s.Releases[0].Agent = make([]byte, 32) },
		func(s *v1.NodeReview) { s.Releases[0].Digest = []byte{1} },
		func(s *v1.NodeReview) { s.Releases[0].Generation = 0 },
		func(s *v1.NodeReview) { s.Releases[0].Kind = "transferred" },
		func(s *v1.NodeReview) { s.Releases[0].ProtoReflect().SetUnknown([]byte{48, 1}) },
		func(s *v1.NodeReview) { s.Grants = nil },
		func(s *v1.NodeReview) {
			s.Pending = 0
			s.Grants[0].State = "expired"
		},
		func(s *v1.NodeReview) {
			s.Grants[0].State = "future"
			s.Grants[1].State = "current"
		},
		func(s *v1.NodeReview) { s.Grants = append(s.Grants, s.Grants[0]) },
		func(s *v1.NodeReview) { s.Grants[0] = s.Grants[1] },
		func(s *v1.NodeReview) { s.Grants[0] = nil },
		func(s *v1.NodeReview) { s.Grants[0].Binding = "repository-write" },
		func(s *v1.NodeReview) { s.Grants[0].State = "active" },
		func(s *v1.NodeReview) { s.Grants[0].Expires = math.MaxUint64 },
		func(s *v1.NodeReview) { s.Grants[0].ProtoReflect().SetUnknown([]byte{32, 1}) },
	} {
		bad := proto.Clone(original).(*v1.NodeReview)
		mutate(bad)
		if _, err := codec.Marshal(bad); err == nil {
			t.Fatalf("encoded invalid case %d", i)
		}
		invalid, err := proto.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		reject(invalid)
	}
	if CheckNodeReview(&v1.NodeReview{Profile: "lab", Generation: 1}) != nil {
		t.Fatal("empty review rejected")
	}
}
