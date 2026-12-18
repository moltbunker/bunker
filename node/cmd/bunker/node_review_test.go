package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	pb "bunker.local/node/internal/rpc/controlv1"
)

func TestNodeReviewJSON(t *testing.T) {
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	s := &pb.NodeReview{Profile: "lab", Generation: 1<<53 + 1}
	if err := writeNodeReview(enc, "lab", s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"releases":[],"grants":[]`) {
		t.Fatal("missing empty arrays")
	}
	out.Reset()
	s.NetworkEnabled = true
	s.Rejected = 1<<53 + 1
	s.Agents = 1
	s.Releases = []*pb.ReleaseEvent{{Network: "public", Agent: bytes.Repeat([]byte{0xab}, 32),
		Generation: 1<<53 + 1, Digest: bytes.Repeat([]byte{0xcd}, 32), Kind: "approved"}}
	s.Grants = []*pb.GrantStatus{{Binding: "email-send", State: "current", Expires: 1<<53 + 1}}
	s.Pending = 1
	if err := writeNodeReview(enc, "lab", s); err != nil {
		t.Fatal(err)
	}
	line := out.String()
	if !json.Valid(out.Bytes()) || strings.Count(line, "\n") != 1 || strings.Count(line, `"9007199254740993"`) != 4 ||
		!strings.Contains(line, `"agent":"`+strings.Repeat("ab", 32)+`"`) ||
		!strings.Contains(line, `"digest":"`+strings.Repeat("cd", 32)+`"`) {
		t.Fatal("wrong review encoding")
	}
	out.Reset()
	if err := writeNodeReview(enc, "stale", s); err != errReply || out.Len() != 0 {
		t.Fatal("wrong profile emitted")
	}
	s.Grants[0].Binding = "private-detail"
	if err := writeNodeReview(enc, "lab", s); err != errReply || out.Len() != 0 {
		t.Fatal("unreviewed literal emitted")
	}
}
