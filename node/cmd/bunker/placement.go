package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/placement"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var errSelection = errors.New("invalid or expired placement selection")

type placementOptions struct {
	pins                   releasePins
	deployment, start, end string
	handover               string
	standby                bool
	members                []*pb.PlacementTarget
}

// Preserve the common duration flag contract while rejecting duplicate input.
type placementDeadline struct {
	*time.Duration
	set bool
}

func (*placementDeadline) Type() string { return "duration" }

func (d *placementDeadline) Set(raw string) error {
	value, err := time.ParseDuration(raw)
	if err != nil || d.set {
		return errArguments
	}
	d.set, *d.Duration = true, value
	return nil
}

func (o *placementOptions) bind(cmd *cobra.Command, timeout *time.Duration, defaultTimeout time.Duration) {
	cmd.Long = cmd.Short + ". Supply independently trusted release pins and both lowercase hex approvals. " +
		"Use - for at most one input. List the local member first, then the two remote members. " +
		"For a handover, supply --handover-ms and a fourth --member to take over slot one at that instant. " +
		"The research profile fixes 512 MiB per worker, 4 MiB storage, 1 MiB/s traffic, signed manifest limits and zero spend. " +
		"This records a choice only. It contacts no peers, grants no leases and establishes no readiness."
	o.pins.network = "research"
	bindUniqueString(cmd, "deployment", "Pending deployment ID", &o.deployment)
	bindUniqueString(cmd, "owner", "Trusted owner public key in lowercase `hex`", &o.pins.owner)
	bindUniqueString(cmd, "agent", "Expected stable agent ID in lowercase `hex`", &o.pins.agent)
	bindUniqueString(cmd, "release", "Expected release SHA-256 in lowercase `hex`", &o.pins.digest)
	bindUniqueString(cmd, "release-generation", "Expected positive decimal release generation", &o.pins.generation)
	bindUniqueString(cmd, "start-ms", "Inclusive start in Unix milliseconds", &o.start)
	bindUniqueString(cmd, "end-ms", "Exclusive end in Unix milliseconds", &o.end)
	bindUniqueString(cmd, "handover-ms", "Optional future slot one handover in Unix milliseconds, strictly between start and end", &o.handover)
	cmd.Flags().Func("member", "One `JOB,LEASE,PEERHEX,ADDR[,ADDR]` per provider, standby last (loopback only)", o.addMember)
	*timeout = defaultTimeout
	cmd.Flags().Var(&placementDeadline{Duration: timeout}, "timeout", "Total command deadline, up to 1m")
}

func (o *placementOptions) addMember(value string) error {
	// Bound the split by two IDs, a public key, two multiaddrs and delimiters.
	if len(o.members) >= 4 || len(value) > 2*128+64+2*64+4 {
		return errArguments
	}
	fields := strings.SplitN(value, ",", 6)
	var key [32]byte
	if (len(fields) != 4 && len(fields) != 5) || !requestID.MatchString(fields[0]) ||
		!requestID.MatchString(fields[1]) || !decodePin(fields[2], &key) {
		return errArguments
	}
	target := &pb.PlacementTarget{Job: fields[0], Lease: fields[1], Provider: key[:], Addresses: fields[3:]}
	if _, err := loopback.Commitment(o.pins.network, target.Provider, target.Addresses); err != nil {
		return errArguments
	}
	for _, prior := range o.members {
		if prior.Job == target.Job || prior.Lease == target.Lease || bytes.Equal(prior.Provider, target.Provider) {
			return errArguments
		}
	}
	slices.Sort(target.Addresses) // Canonical listener set per provider. Never reorder slots.
	o.members = append(o.members, target)
	return nil
}

func (o placementOptions) load(ctx context.Context, cmd *cobra.Command, paths []string) (*pb.LockPlacementRequest, error) {
	pin, pinned := o.pins.parse()
	start, startOK := decimalCounter(o.start)
	end, endOK := decimalCounter(o.end)
	var handover uint64
	count := 3
	if o.handover != "" {
		var ok bool
		handover, ok = decimalCounter(o.handover)
		if !ok || handover <= start || handover >= end {
			return nil, errArguments
		}
		count = 4
	}
	if !pinned || !records.ValidIssuer(pin.Owner[:]) || !deploymentID.MatchString(o.deployment) ||
		!startOK || !endOK || start == 0 || end <= start || end > math.MaxInt64 || len(o.members) != count ||
		len(paths) != 3 || (paths[2] == "-" && (paths[0] == "-" || paths[1] == "-")) {
		return nil, errArguments
	}
	plan, err := loadControlPlan(ctx, cmd, paths[:2])
	if err != nil {
		return nil, err
	}
	if file, ok := cmd.InOrStdin().(*os.File); ok && paths[2] == "-" {
		cmd.SetIn(controlStdin{ctx, file})
		defer cmd.SetIn(file)
	}
	text, err := readInput(cmd, paths[2], 2*release.MaxEnvelope+1)
	defer clear(text)
	var approval []byte
	if err == nil {
		approval, err = identity.DecodeApproval(text)
	}
	if err != nil || ctx.Err() != nil {
		clear(plan.authorization)
		clear(approval)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errInput
	}
	return &pb.LockPlacementRequest{
		DeploymentId: o.deployment, ManifestYaml: plan.yaml, PlanApproval: plan.authorization, ReleaseApproval: approval,
		Owner: pin.Owner[:], Agent: pin.Agent[:], ReleaseSha256: pin.Digest[:], ReleaseGeneration: pin.Generation,
		StartMs: int64(start), EndMs: int64(end), HandoverMs: int64(handover), Members: o.members,
	}, nil
}

func placementGeneration(ctx context.Context, client pb.ControlClient, statusHeader *pb.Header, profile string) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	snapshot, err := client.GetStatus(ctx, &pb.StatusRequest{Header: statusHeader})
	if err != nil {
		return 0, controlError(err)
	}
	if snapshot.GetMajor() != rpc.Major || snapshot.Profile != profile || snapshot.Generation == 0 ||
		snapshot.State == pb.Status_STATE_UNSPECIFIED || rpc.CheckKnown(snapshot) != nil {
		return 0, errReply
	}
	if snapshot.State != pb.Status_STATE_READY {
		return 0, errors.New("node is not ready for placement")
	}
	return snapshot.Generation, ctx.Err()
}

func submitPlacement(ctx context.Context, client pb.ControlClient, statusHeader *pb.Header, req *pb.LockPlacementRequest, out *json.Encoder) error {
	boot, err := placementGeneration(ctx, client, statusHeader, req.Header.Profile)
	if err != nil {
		return err
	}
	req.Generation = boot
	// Resolve time only after all inputs and the authenticated boot snapshot.
	selection, err := placement.Verify(ctx, req, time.Now())
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return errSelection
	}
	reply, err := client.LockPlacement(ctx, req)
	if err != nil {
		return controlError(err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if reply == nil || reply.RequestId != req.Header.RequestId || reply.Generation != req.Generation ||
		reply.DeploymentId != req.DeploymentId || !bytes.Equal(reply.SelectionSha256, selection.Digest[:]) ||
		rpc.CheckKnown(reply) != nil {
		return errReply
	}
	return emit(out, struct {
		Deployment string `json:"deployment_id"`
		Selection  string `json:"selection_sha256"`
		Generation uint64 `json:"generation,string"`
	}{req.DeploymentId, hex.EncodeToString(selection.Digest[:]), req.Generation})
}

func submitReservation(ctx context.Context, client pb.ControlClient, statusHeader *pb.Header, req *pb.ReservePlacementRequest, out *json.Encoder) error {
	boot, err := placementGeneration(ctx, client, statusHeader, req.Header.Profile)
	if err != nil {
		return err
	}
	req.Generation = boot
	if rpc.CheckRequest(req) != nil {
		return errArguments
	}
	// Once submitted, a timeout or malformed response cannot rule out a
	// durable hold. Do not retry automatically or expose peer diagnostics.
	retry := "the same deployment and selection"
	if req.Standby {
		retry += " with --standby"
	}
	uncertain := func(err error) error {
		return fmt.Errorf("%w. Reservations may still be held. Retry with %s", err, retry)
	}
	reply, err := client.ReservePlacement(ctx, req)
	if status.Code(err) == codes.OutOfRange {
		return fmt.Errorf("an unconfirmed offer expired. Reservations may still be held. Retry %s to recover an existing receipt only. If it never existed, cancel the pending intent and review outstanding holds before approving a new revision", retry)
	}
	if err != nil {
		return uncertain(controlError(err))
	}
	if err := ctx.Err(); err != nil {
		return uncertain(err)
	}
	if rpc.CheckReservation(req, reply) != nil {
		return uncertain(errReply)
	}
	receipts := make([]string, len(reply.ReceiptSha256))
	for i, raw := range reply.ReceiptSha256 {
		receipts[i] = hex.EncodeToString(raw)
	}
	if err := emit(out, struct {
		Deployment string   `json:"deployment_id"`
		Selection  string   `json:"selection_sha256"`
		Generation uint64   `json:"generation,string"`
		Receipts   []string `json:"receipt_sha256"`
	}{req.DeploymentId, hex.EncodeToString(req.SelectionSha256), boot, receipts}); err != nil {
		return uncertain(err)
	}
	return nil
}
