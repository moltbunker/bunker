package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func (o *controlOptions) bindWorkflow(cmd *cobra.Command) {
	cmd.Long = cmd.Short + ". Choose submit, schedule, cancel, approve, dispatch, status or reconcile. " +
		"Submit, schedule, approve and reconcile read one lowercase hex packet from stdin. " +
		"Schedule uses a signed delivery time. Cancel stops a schedule only before dispatch starts. " +
		"Use a fresh request ID on every call and keep the same operation ID across restarts. " +
		"After an interruption, check status before retrying. Reconcile an uncertain operation with the recipient's signed completion."
	o.timeout = 15 * time.Second
	cmd.Flags().Var(&placementDeadline{Duration: &o.timeout}, "timeout", "Total command deadline, up to 15s")
	bindUniqueString(cmd, "generation", "Expected daemon generation (required)", &o.generation)
	bindUniqueString(cmd, "id", "Unique request ID for this daemon generation (required)", &o.id)
	bindUniqueString(cmd, "operation", "Stable 32-byte operation ID in lowercase hex (required)", &o.digest)
}

func (o *controlOptions) loadWorkflow(ctx context.Context, cmd *cobra.Command, action string) (*pb.WorkflowRequest, error) {
	var operation [32]byte
	generation, ok := decimalCounter(o.generation)
	if !ok || generation == 0 || !decodePin(o.digest, &operation) || !requestID.MatchString(o.id) || o.timeout > 15*time.Second {
		return nil, errArguments
	}
	q := &pb.WorkflowRequest{Generation: generation, Action: action, Operation: operation[:]}
	var limit int
	switch action {
	case "status", "dispatch", "cancel":
		return q, nil
	case "submit", "schedule", "reconcile":
		limit = rpc.MaxWorkflowPacket
	case "approve":
		limit = rpc.MaxWorkflowApproval
	default:
		return nil, errArguments
	}
	if file, ok := cmd.InOrStdin().(*os.File); ok {
		cmd.SetIn(controlStdin{ctx, file})
		defer cmd.SetIn(file)
	}
	data, err := readInput(cmd, "-", 2*limit+1)
	defer clear(data)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	data = bytes.TrimSuffix(data, []byte{'\n'})
	if err != nil || len(data) == 0 || len(data)%2 != 0 || len(data) > limit*2 {
		return nil, errArguments
	}
	for _, b := range data {
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return nil, errArguments
		}
	}
	q.Packet = make([]byte, len(data)/2)
	if _, err := hex.Decode(q.Packet, data); err != nil {
		clear(q.Packet)
		return nil, errArguments
	}
	return q, nil
}

func runWorkflow(ctx context.Context, client *api.Client, q *pb.WorkflowRequest, out *json.Encoder) error {
	reply, err := client.Workflow(ctx, q)
	if err != nil {
		return controlError(err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return writeWorkflow(out, q, reply)
}

func writeWorkflow(out *json.Encoder, q *pb.WorkflowRequest, r *pb.WorkflowReply) error {
	if rpc.CheckWorkflow(q, r) != nil {
		return errReply
	}
	return emit(out, struct {
		Operation string `json:"operation"`
		Binding   string `json:"binding"`
		Phase     string `json:"phase"`
		Reply     string `json:"reply"`
	}{hex.EncodeToString(r.Operation), r.Binding, r.Phase, hex.EncodeToString(r.Reply)})
}
