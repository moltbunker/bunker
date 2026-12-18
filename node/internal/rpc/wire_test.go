package rpc

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/rpc/workerv1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const generation = 9007199254740993

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	buf, err := os.ReadFile("../../../tests/fixtures/" + name + ".hex")
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(buf)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func sized(b []byte) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) }
func TestGoldenFrames(t *testing.T) {
	var status controlv1.Status
	raw := fixture(t, "control-status")
	if err := proto.Unmarshal(raw, &status); err != nil {
		t.Fatal(err)
	}
	if err := CheckKnown(&status); err != nil {
		t.Fatal(err)
	}
	jsonFixture, err := os.ReadFile("../../../tests/fixtures/control-status.json")
	if err != nil {
		t.Fatal(err)
	}
	var projection controlv1.Status
	if err := protojson.Unmarshal(jsonFixture, &projection); err != nil || !proto.Equal(&projection, &status) {
		t.Fatalf("JSON and protobuf diverge: %v", err)
	}
	if status.Major != Major || status.Generation != generation || status.ConnectedPeers != 2 || status.Profile != "lab" || status.State != controlv1.Status_STATE_READY || status.Capabilities != 15 {
		t.Fatal("wrong control fixture")
	}
	got, err := proto.Marshal(&status)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("changed control wire encoding")
	}
	b := sized(fixture(t, "worker-result"))
	f, err := ReadFrame(bytes.NewReader(b), generation)
	if err != nil {
		t.Fatal(err)
	}
	decision := f.GetResult().GetDecision()
	if decision == nil || decision.NextState == nil || len(decision.NextState) != 0 || string(decision.Reply) != "ok" {
		t.Fatal("lost optional byte presence")
	}
	var out bytes.Buffer
	if err := WriteFrame(&out, f); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), b) {
		t.Fatal("changed worker wire encoding")
	}
	decision.NextState = nil
	out.Reset()
	if err := WriteFrame(&out, f); err != nil {
		t.Fatal(err)
	}
	second, err := ReadFrame(&out, generation)
	if err != nil || second.GetResult().GetDecision().NextState != nil {
		t.Fatal("absent state changed")
	}
}
func TestRefuseInvalidFrames(t *testing.T) {
	b := fixture(t, "worker-result")
	for _, tt := range []struct {
		name string
		wire []byte
		gen  uint64
		want error
	}{
		{"short header", []byte{0}, generation, io.ErrUnexpectedEOF},
		{"short body", sized(b)[:6], generation, io.ErrUnexpectedEOF},
		{"zero", sized(nil), generation, ErrSize},
		{"too large", binary.BigEndian.AppendUint32(nil, MaxWorkerBytes+1), generation, ErrSize},
		{"different launch", sized(b), generation + 1, ErrFrame},
		{"unknown major", sized(append([]byte{8, 2}, b[2:]...)), generation, ErrVersion},
		{"duplicate field", sized(append(b, 8, 1)), generation, ErrFrame},
		{"unknown field", sized(append(b, 120, 1)), generation, ErrUnknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ReadFrame(bytes.NewReader(tt.wire), tt.gen); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}
func TestControlRequest(t *testing.T) {
	r := &controlv1.StopRequest{Header: &controlv1.Header{Major: 1, Profile: "lab", RequestId: "id"}}
	if err := CheckRequest(r); err != nil {
		t.Fatal(err)
	}
	r.Header.Major = 2
	if !errors.Is(CheckRequest(r), ErrVersion) {
		t.Fatal("accepted other major")
	}
	r.Header.Major = 1
	for _, bad := range []string{"../outside", "a/b", "a b", "a\n", "∂", "", strings.Repeat("x", 65)} {
		r.Header.Profile = bad
		if CheckRequest(r) == nil {
			t.Errorf("accepted profile %q", bad)
		}
	}
	r.Header.Profile = "lab"
	r.Header.ProtoReflect().SetUnknown([]byte{120, 1})
	if !errors.Is(CheckRequest(r), ErrUnknown) {
		t.Fatal("accepted nested unknown")
	}
	d := &workerv1.Decision{Effects: []*workerv1.Effect{{Kind: 99}}}
	if !errors.Is(CheckKnown(d), ErrUnknown) {
		t.Fatal("accepted nested unknown enum")
	}
}

func TestBoundEffectsBeforeDecoding(t *testing.T) {
	d := &workerv1.Decision{}
	for range MaxEffects + 1 {
		d.Effects = append(d.Effects, &workerv1.Effect{Kind: workerv1.Effect_KIND_SEND})
	}
	f := &workerv1.Frame{Major: Major, Generation: generation, Body: &workerv1.Frame_Result{Result: &workerv1.Result{RequestId: "id", Outcome: &workerv1.Result_Decision{Decision: d}}}}
	payload, err := proto.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(boundFields(payload, f.ProtoReflect().Descriptor()), ErrSize) {
		t.Fatal("unbounded allocation before unmarshal")
	}
	if !errors.Is(WriteFrame(io.Discard, f), ErrSize) {
		t.Fatal("accepted oversized effect list")
	}
	d.Effects = d.Effects[:MaxEffects]
	var frame bytes.Buffer
	if err := WriteFrame(&frame, f); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(&frame, generation); err != nil {
		t.Fatal(err)
	}
}
func FuzzWorkerFrames(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		if len(data) >= 4 && binary.BigEndian.Uint32(data) > 4096 {
			return
		}
		_, _ = ReadFrame(bytes.NewReader(data), generation)
	})
}
