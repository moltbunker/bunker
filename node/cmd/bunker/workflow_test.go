package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func TestWorkflowArguments(t *testing.T) {
	dir := t.TempDir()
	op := strings.Repeat("ab", 32)
	args := []string{"workflow", "submit", "--profile", dir, "--id", "r-1", "--generation", "1", "--operation", op}
	for _, in := range []string{"", "\n", "01\n\n", "01\r\n", "01\n01", "f", "AB", "0x01", "a ", privateMarker,
		strings.Repeat("aa", rpc.MaxWorkflowPacket+1)} {
		controlFailure(t, t.Context(), strings.NewReader(in), errArguments, args...)
	}
	for i, values := range map[int][]string{
		1: {privateMarker, "upload", "submit-url"},
		5: {"", privateMarker + "/", strings.Repeat("a", 129)},
		7: {"0", "01", "-1", "18446744073709551616"},
		9: {strings.ToUpper(op), strings.Repeat("0", 64), op[:62]},
	} {
		for _, invalid := range values {
			input := append([]string(nil), args...)
			input[i] = invalid
			controlFailure(t, t.Context(), strings.NewReader("aa\n"), errArguments, input...)
		}
	}
	for _, more := range [][]string{{privateMarker}, {"--id", "r-1"}, {"--operation", op}, {"--profile", dir}, {"--generation", "1"}, {"--timeout", "16s"}, {"--timeout", "1s", "--timeout", "1s"}} {
		controlFailure(t, t.Context(), strings.NewReader("aa\n"), errArguments, append(args, more...)...)
	}
	args[1] = "approve"
	controlFailure(t, t.Context(), strings.NewReader(strings.Repeat("01", rpc.MaxWorkflowApproval+1)), errArguments, args...)
	args[1] = "reconcile"
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	controlFailure(t, t.Context(), r, context.DeadlineExceeded, append(args, "--timeout", "25ms")...)
}

func TestWorkflowInput(t *testing.T) {
	o := controlOptions{timeout: 15 * time.Second, digest: strings.Repeat("1c", 32), id: "r-1", generation: "9007199254740993"}
	for _, test := range []struct {
		action string
		size   int
	}{
		{"submit", rpc.MaxWorkflowPacket}, {"schedule", rpc.MaxWorkflowPacket}, {"approve", rpc.MaxWorkflowApproval},
		{"cancel", 0},
		{"status", 0}, {"dispatch", 0}, {"reconcile", rpc.MaxWorkflowPacket},
	} {
		cmd := &cobra.Command{}
		in := strings.NewReader(strings.Repeat("ab", test.size) + "\n")
		cmd.SetIn(in)
		q, err := o.loadWorkflow(t.Context(), cmd, test.action)
		if err != nil || q.Generation != 1<<53+1 || q.Action != test.action || !bytes.Equal(q.Packet, bytes.Repeat([]byte{0xab}, test.size)) ||
			!bytes.Equal(q.Operation, bytes.Repeat([]byte{0x1c}, 32)) || (test.size == 0 && in.Len() != 1) {
			t.Fatal("invalid packet", test.action, err)
		}
	}
}

func TestWorkflowProjection(t *testing.T) {
	q := &pb.WorkflowRequest{Header: &pb.Header{Major: rpc.Major, Profile: "p", RequestId: "r"}, Generation: 2,
		Operation: bytes.Repeat([]byte{0xaa}, 32), Action: "status"}
	r := &pb.WorkflowReply{RequestId: "r", Generation: 2, Action: q.Action, Operation: bytes.Clone(q.Operation),
		Binding: "model-complete", Phase: "completed", Reply: []byte{0, 0xff, '\n'}}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	want := "{\"operation\":\"" + strings.Repeat("aa", 32) + "\",\"binding\":\"model-complete\",\"phase\":\"completed\",\"reply\":\"00ff0a\"}\n"
	if err := writeWorkflow(enc, q, r); err != nil || out.String() != want {
		t.Fatal("unexpected output", err)
	}
	out.Reset()
	r.Phase = "uncertain"
	if err := writeWorkflow(enc, q, r); !errors.Is(err, errReply) || out.Len() != 0 {
		t.Fatal("exposed uncertain bytes")
	}
	r.Reply = nil
	r.Operation[0]++
	if err := writeWorkflow(enc, q, r); !errors.Is(err, errReply) || out.Len() != 0 {
		t.Fatal("accepted wrong operation")
	}
}
