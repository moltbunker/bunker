package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

// The operator chooses the verifier before reading an untrusted reply or
// approval. The selection digest independently pins the placement version.
func checkCommitApproval(req *pb.CommitLaunchRequest) error {
	check := routing.CheckLaunchApproval
	if req.Standby {
		check = routing.CheckHandoverApproval
	}
	return check(req.ActivationApproval, req.DeploymentId, [32]byte(req.SelectionSha256), [32]byte(req.ActivationSha256), time.Now())
}

func (o *controlOptions) loadCommit(ctx context.Context, cmd *cobra.Command, path string, selection [32]byte) (*pb.CommitLaunchRequest, error) {
	var activation [32]byte
	if !decodePin(o.activation, &activation) || selection == activation {
		return nil, errArguments
	}
	if file, ok := cmd.InOrStdin().(*os.File); ok && path == "-" {
		cmd.SetIn(controlStdin{ctx, file})
		defer cmd.SetIn(file)
	}
	text, err := readInput(cmd, path, 2*routing.MaxEnvelope+1)
	defer clear(text)
	var approval []byte
	if err == nil {
		approval, err = identity.DecodeApproval(text)
	}
	req := &pb.CommitLaunchRequest{
		DeploymentId: o.placement.deployment, SelectionSha256: selection[:],
		ActivationSha256: activation[:], ActivationApproval: approval, Standby: o.placement.standby,
	}
	if err == nil && ctx.Err() == nil {
		err = checkCommitApproval(req)
	}
	if err != nil || ctx.Err() != nil {
		clear(approval)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errInput
	}
	return req, nil
}

func submitPrepareLaunch(ctx context.Context, client pb.ControlClient, statusHeader *pb.Header, req *pb.PrepareLaunchRequest, out *json.Encoder) error {
	boot, err := placementGeneration(ctx, client, statusHeader, req.Header.Profile)
	if err != nil {
		return err
	}
	req.Generation = boot
	if rpc.CheckRequest(req) != nil {
		return errArguments
	}
	reply, err := client.PrepareLaunch(ctx, req)
	if err != nil {
		return controlError(err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if rpc.CheckPreparedLaunch(req, reply) != nil {
		return errReply
	}
	inspect := routing.InspectLaunchPacket
	if req.Standby {
		inspect = routing.InspectHandoverPacket
	}
	summary, err := inspect(reply.Packet, req.DeploymentId, [32]byte(req.SelectionSha256), [32]byte(reply.ActivationSha256), time.Now())
	if err != nil {
		return errReply
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return emit(out, struct {
		Deployment   string `json:"deployment_id"`
		Selection    string `json:"selection_sha256"`
		Activation   string `json:"activation_sha256"`
		Generation   uint64 `json:"generation,string"`
		Packet       string `json:"packet_hex"`
		Ready        uint32 `json:"ready"`
		Retained     uint32 `json:"retained_remote"`
		ValidUntilMS int64  `json:"valid_until_ms,string"`
		RecoveryOnly bool   `json:"recovery_only"`
	}{req.DeploymentId, hex.EncodeToString(req.SelectionSha256), hex.EncodeToString(reply.ActivationSha256),
		boot, hex.EncodeToString(reply.Packet), summary.Ready, summary.Retained, summary.ValidUntilMS, summary.RecoveryOnly})
}

func submitCommitLaunch(ctx context.Context, client pb.ControlClient, statusHeader *pb.Header, req *pb.CommitLaunchRequest, out *json.Encoder) error {
	boot, err := placementGeneration(ctx, client, statusHeader, req.Header.Profile)
	if err != nil {
		return err
	}
	req.Generation = boot
	if rpc.CheckRequest(req) != nil {
		return errArguments
	}
	// A slow status exchange may have used up the approval's remaining life.
	if checkCommitApproval(req) != nil {
		return errInput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	uncertain := func(err error) error {
		if req.Standby {
			return fmt.Errorf("%w. Launch may have committed. Retry only with --standby and the same deployment, selection, activation and approval. Fresh standby launch evidence can only be collected before the handover", err)
		}
		return fmt.Errorf("%w. Launch may have committed. Retry only with the same deployment, selection, activation and approval. If still uncommitted after proof expiry, repeat reserve-placement after restart, then prepare-launch and re-sign the same activation with the original owner journal", err)
	}
	reply, err := client.CommitLaunch(ctx, req)
	if err != nil {
		return uncertain(controlError(err))
	}
	if err := ctx.Err(); err != nil {
		return uncertain(err)
	}
	if rpc.CheckCommittedLaunch(req, reply) != nil {
		return uncertain(errReply)
	}
	if err := emit(out, struct {
		Deployment string `json:"deployment_id"`
		Selection  string `json:"selection_sha256"`
		Activation string `json:"activation_sha256"`
		Generation uint64 `json:"generation,string"`
		Approval   string `json:"approval_sha256"`
	}{req.DeploymentId, hex.EncodeToString(req.SelectionSha256), hex.EncodeToString(req.ActivationSha256), boot, hex.EncodeToString(reply.ApprovalSha256)}); err != nil {
		return uncertain(err)
	}
	return nil
}
