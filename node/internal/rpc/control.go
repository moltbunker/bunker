package rpc

import (
	"bytes"
	"crypto/sha256"
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/mem"
	"google.golang.org/protobuf/proto"

	"bunker.local/node/internal/rpc/controlv1"
)

var ErrControl = errors.New("invalid control message")

// ControlServerOptions pins the v1 codec even if a peer requests a different
// content subtype. Socket ownership, session checks and method authorization
// remain the responsibility of the daemon.
func ControlServerOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.ForceServerCodecV2(controlCodec{}),
		grpc.MaxRecvMsgSize(MaxControlBytes),
		grpc.MaxSendMsgSize(MaxControlBytes),
	}
}

// ControlDialOption applies the same wire contract to clients, including
// streamed snapshots. Callers must also configure the authenticated transport.
func ControlDialOption() grpc.DialOption {
	return grpc.WithDefaultCallOptions(
		grpc.ForceCodecV2(controlCodec{}),
		grpc.MaxCallRecvMsgSize(MaxControlBytes),
		grpc.MaxCallSendMsgSize(MaxControlBytes),
	)
}

// A per-connection codec avoids changing the global gRPC registry or making
// privileged validation depend on a caller-selected content subtype.
type controlCodec struct{}

func (controlCodec) Name() string { return "proto" }

func controlLimit(m proto.Message) int {
	switch m.(type) {
	case *controlv1.PrivateStorageRequest:
		return 8 << 10
	case *controlv1.PrivateStorageReply:
		return 256 << 10
	case *controlv1.LocalPaymentRequest, *controlv1.WalletQuoteRequest:
		return 1024
	case *controlv1.LocalPaymentReply:
		return 6 << 10 // includes up to two bounded EIP-712 documents
	case *controlv1.WalletQuery, *controlv1.WalletAction, *controlv1.WalletRefundRequest:
		return 512
	case *controlv1.WalletSnapshot:
		return 3072
	case *controlv1.DiagnosticsRequest, *controlv1.DiagnosticsReply, *controlv1.ReportRequest:
		return 1024
	case *controlv1.FollowReport:
		return 80 << 10
	case *controlv1.GitHubProjectReply, *controlv1.PrepareWasmReleaseRequest:
		return 8 << 10
	case *controlv1.WasmReleaseDraft:
		return 13 << 10
	case *controlv1.DeploymentTermsReply:
		return 10 << 10 // up to 8 KiB for the draft, plus terms and identifiers
	case *controlv1.DeploymentTermsRequest,
		*controlv1.VerifiedPlan, *controlv1.VerifiedRelease,
		*controlv1.VerifiedActivation, *controlv1.VerifiedPaperBuild,
		*controlv1.BuilderMeasurement:
		return 1024
	case *controlv1.BuildStatusRequest, *controlv1.PublicReaderReady,
		*controlv1.PaperBuildResult:
		return 4 << 10
	case *controlv1.BuildStatus:
		return 12 << 10
	case *controlv1.HarnessRequest:
		return 134 << 10
	case *controlv1.HarnessReply:
		return 68 << 10
	case *controlv1.ValidateManifestRequest, *controlv1.VerifyPlanRequest,
		*controlv1.VerifyActivationRequest, *controlv1.PublicReaderRequest:
		return 160 << 10
	case *controlv1.VerifyReleaseRequest, *controlv1.ReviewPaperBuildRequest,
		*controlv1.VerifyPaperBuildRequest, *controlv1.ApplyPaperBuildRequest:
		return 416 << 10
	case *controlv1.ProposePaperBuildRequest, *controlv1.MeasureBuilderRequest,
		*controlv1.PaperBuildReview:
		return 8 << 10
	case *controlv1.PaperProposal:
		return 9 << 10
	case *controlv1.WasmReaderRequest:
		return 280 << 10
	case *controlv1.WasmReaderReply:
		return 260 << 10
	case *controlv1.BuildGitHubRequest, *controlv1.CheckFollowsRequest, *controlv1.BuildProjectRequest, *controlv1.ProjectBuildReply:
		return 4096
	case *controlv1.RecoveryKitRequest, *controlv1.CreateProjectRequest, *controlv1.CreateProjectReply, *controlv1.OpenOwnerRequest, *controlv1.InspectBuildRequest:
		return 4096
	case *controlv1.ProviderControlRequest, *controlv1.ProviderControlReply, *controlv1.OwnerReply, *controlv1.OwnerAgentRequest:
		return 1024
	case *controlv1.BuildAgentRequest:
		// Build accepts 64 KiB of source and a binary probe up to 256 KiB.
		return 324 << 10
	case *controlv1.BuildReview:
		return 5 << 10
	case *controlv1.TestBuildRequest, *controlv1.TestBuildReply, *controlv1.BuildAgentReply:
		return 270 << 10
	case *controlv1.NodeReview:
		return 4096
	case *controlv1.WorkflowRequest:
		return MaxWorkflowPacket + 512
	case *controlv1.WorkflowReply:
		return MaxWorkflowReply + 512
	case *controlv1.LaunchSnapshotRequest, *controlv1.LaunchSnapshot, *controlv1.ProviderStatus,
		*controlv1.AvailabilityRequest, *controlv1.Availability:
		return 512
	case *controlv1.AgentRequest, *controlv1.AgentDataRequest, *controlv1.AgentDataPlan:
		return 512
	case *controlv1.PrepareAgentRequest, *controlv1.ChangeAgentRequest, *controlv1.AgentReply:
		return 4096
	case *controlv1.SignedAgentRequest, *controlv1.PreparedAgent, *controlv1.AgentProof:
		return 16 << 10
	}
	return MaxControlBytes
}

func (controlCodec) Marshal(v any) (mem.BufferSlice, error) {
	m, ok := v.(proto.Message)
	if !ok || !controlRoot(m) {
		return nil, ErrControl
	}
	if n := proto.Size(m); n == 0 || n > controlLimit(m) {
		return nil, ErrSize
	}
	snapshot, err := controlSnapshot(m)
	if err != nil {
		return nil, err
	}
	raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(snapshot)
	if err != nil {
		return nil, ErrControl
	}
	return mem.BufferSlice{mem.SliceBuffer(raw)}, nil
}

func (controlCodec) Unmarshal(data mem.BufferSlice, v any) error {
	dst, ok := v.(proto.Message)
	if !ok {
		return ErrControl
	}
	if n := data.Len(); n == 0 || n > controlLimit(dst) {
		return ErrSize
	}
	return DecodeControl(data.Materialize(), dst)
}

// DecodeControl validates the original bytes before exposing a decoded value.
// An interceptor sees only the merged Protobuf object and cannot distinguish a
// duplicate major or measure the original message. Leave dst untouched on error.
func DecodeControl(raw []byte, dst proto.Message) error {
	if len(raw) == 0 || len(raw) > controlLimit(dst) {
		return ErrSize
	}
	if !controlRoot(dst) {
		return ErrControl
	}
	if err := boundFields(raw, dst.ProtoReflect().Descriptor()); err != nil {
		if errors.Is(err, ErrFrame) {
			return ErrControl
		}
		return err
	}
	m := dst.ProtoReflect().New().Interface()
	if err := (proto.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(raw, m); err != nil {
		return ErrControl
	}
	snapshot, err := controlSnapshot(m)
	if err != nil {
		return err
	}
	// Match the pinned encoders for this closed, map-free v1 schema. This
	// also detects truncated high bits, nonminimal varints and explicit defaults.
	encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(m)
	if err != nil || !bytes.Equal(raw, encoded) {
		return ErrControl
	}
	proto.Reset(dst)
	proto.Merge(dst, snapshot)
	return nil
}

func controlRoot(m proto.Message) bool {
	if m == nil || !m.ProtoReflect().IsValid() {
		return false
	}
	switch m.(type) {
	case *controlv1.PrivateStorageRequest, *controlv1.PrivateStorageReply, *controlv1.LocalPaymentRequest, *controlv1.LocalPaymentReply:
		return true
	case *controlv1.WalletQuery, *controlv1.WalletQuoteRequest, *controlv1.WalletAction, *controlv1.WalletRefundRequest, *controlv1.WalletSnapshot:
		return true
	case *controlv1.ChallengeRequest, *controlv1.StatusRequest, *controlv1.WatchRequest,
		*controlv1.InvokeRequest, *controlv1.InvokeResponse, *controlv1.CancelInvocationRequest,
		*controlv1.QueryPublicRequest, *controlv1.QueryPublicResponse,
		*controlv1.PlanRequest, *controlv1.ApprovalRequest, *controlv1.DeployRequest,
		*controlv1.LockPlacementRequest, *controlv1.LockPlacementResponse,
		*controlv1.ReservePlacementRequest, *controlv1.ReservePlacementResponse,
		*controlv1.PrepareLaunchRequest, *controlv1.PrepareLaunchResponse,
		*controlv1.CommitLaunchRequest, *controlv1.CommitLaunchResponse,
		*controlv1.LaunchSnapshotRequest, *controlv1.LaunchSnapshot,
		*controlv1.AvailabilityRequest, *controlv1.Availability,
		*controlv1.WorkflowRequest, *controlv1.WorkflowReply,
		*controlv1.ProviderStatus, *controlv1.NodeReview,
		*controlv1.DiagnosticsRequest, *controlv1.DiagnosticsReply, *controlv1.ReportRequest, *controlv1.ReportPage,
		*controlv1.BuildProjectRequest, *controlv1.ProjectBuildReply, *controlv1.CheckFollowsRequest,
		*controlv1.BuildGitHubRequest, *controlv1.GitHubProjectReply, *controlv1.FollowReport,
		*controlv1.PrepareAgentRequest, *controlv1.AgentRequest, *controlv1.SignedAgentRequest,
		*controlv1.ChangeAgentRequest, *controlv1.QueryAgentRequest, *controlv1.AgentList, *controlv1.PreparedAgent,
		*controlv1.AgentReply, *controlv1.AgentProof, *controlv1.AgentAnswer,
		*controlv1.AgentDataRequest, *controlv1.AgentDataPlan,
		*controlv1.RecoveryKitRequest, *controlv1.CreateProjectRequest, *controlv1.CreateProjectReply,
		*controlv1.PrepareWasmReleaseRequest, *controlv1.WasmReleaseDraft,
		*controlv1.DeploymentTermsRequest, *controlv1.DeploymentTermsReply,
		*controlv1.VerifiedPlan, *controlv1.VerifiedRelease,
		*controlv1.VerifiedActivation, *controlv1.VerifiedPaperBuild,
		*controlv1.BuilderMeasurement, *controlv1.BuildStatusRequest,
		*controlv1.PublicReaderReady, *controlv1.PaperBuildResult,
		*controlv1.BuildStatus, *controlv1.HarnessRequest,
		*controlv1.HarnessReply, *controlv1.ValidateManifestRequest,
		*controlv1.VerifyPlanRequest, *controlv1.VerifyActivationRequest,
		*controlv1.PublicReaderRequest, *controlv1.VerifyReleaseRequest,
		*controlv1.ReviewPaperBuildRequest, *controlv1.VerifyPaperBuildRequest,
		*controlv1.ApplyPaperBuildRequest, *controlv1.ProposePaperBuildRequest,
		*controlv1.MeasureBuilderRequest, *controlv1.PaperBuildReview,
		*controlv1.PaperProposal,
		*controlv1.WasmReaderRequest, *controlv1.WasmReaderReply,
		*controlv1.ProviderControlRequest, *controlv1.ProviderControlReply,
		*controlv1.OpenOwnerRequest, *controlv1.OwnerAgentRequest, *controlv1.OwnerReply,
		*controlv1.BuildAgentRequest, *controlv1.BuildAgentReply, *controlv1.InspectBuildRequest,
		*controlv1.BuildReview, *controlv1.TestBuildRequest, *controlv1.TestBuildReply,
		*controlv1.InspectRequest, *controlv1.CancelRequest, *controlv1.DrainRequest,
		*controlv1.StopRequest, *controlv1.ChallengeResponse, *controlv1.Status, *controlv1.Activity,
		*controlv1.PlanResponse, *controlv1.Approval, *controlv1.Deployment, *controlv1.Acknowledgement:
		return true
	}
	return false
}

func checkControl(m proto.Message) error {
	if req, ok := m.(ControlRequest); ok {
		return CheckRequest(req)
	}
	if result, ok := m.(*controlv1.ProviderStatus); ok {
		return CheckProviderStatus(result)
	}
	if result, ok := m.(*controlv1.NodeReview); ok {
		return CheckNodeReview(result)
	}
	if err := CheckKnown(m); err != nil {
		return err
	}
	switch r := m.(type) {
	case *controlv1.GitHubProjectReply, *controlv1.FollowReport:
		return CheckGitHubReply(r)
	case *controlv1.DiagnosticsReply:
		return CheckDiagnosticsReply(r)
	case *controlv1.ReportPage:
		return CheckReportPage(r)
	case *controlv1.ProjectBuildReply:
		return CheckProjectBuildReply(r)
	case *controlv1.CreateProjectReply:
		return CheckProjectReply(r)
	case *controlv1.WasmReleaseDraft:
		return CheckWasmReleaseDraft(r)
	case *controlv1.DeploymentTermsReply:
		return CheckDeploymentTermsReply(r)
	case *controlv1.HarnessReply:
		return CheckHarnessReply(r)
	case *controlv1.BuildStatus:
		return CheckBuildStatus(r)
	case *controlv1.WalletSnapshot:
		return CheckWalletSnapshot(r)
	case *controlv1.PrivateStorageReply:
		return CheckPrivateStorageReply(r)
	case *controlv1.LocalPaymentReply:
		return CheckLocalPaymentReply(r)
	case *controlv1.PublicReaderReady:
		return CheckPublicReaderReady(r)
	case *controlv1.VerifiedPlan, *controlv1.VerifiedRelease,
		*controlv1.VerifiedActivation, *controlv1.PaperBuildReview,
		*controlv1.PaperProposal, *controlv1.VerifiedPaperBuild,
		*controlv1.BuilderMeasurement, *controlv1.PaperBuildResult:
		return CheckPaperReply(r)
	case *controlv1.WasmReaderReply:
		return CheckWasmReaderReply(r)
	case *controlv1.ProviderControlReply:
		return CheckProviderControlReply(r)
	case *controlv1.OwnerReply, *controlv1.BuildAgentReply, *controlv1.TestBuildReply, *controlv1.BuildReview:
		return checkAuthoringReply(r)
	}
	if err := CheckAgentReply(m); err != nil {
		return err
	}
	if result, ok := m.(*controlv1.Availability); ok {
		return checkAvailabilityResult(result)
	}
	if result, ok := m.(*controlv1.WorkflowReply); ok {
		return checkWorkflowReply(result)
	}
	if result, ok := m.(selectionReply); ok {
		if result.GetGeneration() == 0 || !deploymentID.MatchString(result.GetDeploymentId()) ||
			len(result.GetRequestId()) > 128 || !identifier.MatchString(result.GetRequestId()) ||
			!validCommitment(result.GetSelectionSha256()) {
			return ErrControl
		}
	}
	if result, ok := m.(*controlv1.ReservePlacementResponse); ok {
		// The codec has no request context. CheckReservation binds the
		// exact count to the operator's standby decision on both sides.
		if n := len(result.ReceiptSha256); n != 3 && n != 4 {
			return ErrControl
		}
		seen := map[[32]byte]bool{[32]byte(result.SelectionSha256): true}
		for _, raw := range result.ReceiptSha256 {
			if !validCommitment(raw) || seen[[32]byte(raw)] {
				return ErrControl
			}
			seen[[32]byte(raw)] = true
		}
	}
	if result, ok := m.(*controlv1.PrepareLaunchResponse); ok {
		if !validCommitment(result.ActivationSha256) || bytes.Equal(result.ActivationSha256, result.SelectionSha256) ||
			len(result.Packet) == 0 || len(result.Packet) > maxLaunchPacket {
			return ErrControl
		}
	}
	if result, ok := m.(*controlv1.CommitLaunchResponse); ok {
		if !validCommitment(result.ActivationSha256) || bytes.Equal(result.ActivationSha256, result.SelectionSha256) ||
			!validCommitment(result.ApprovalSha256) || bytes.Equal(result.ApprovalSha256, result.SelectionSha256) ||
			bytes.Equal(result.ApprovalSha256, result.ActivationSha256) {
			return ErrControl
		}
	}
	if result, ok := m.(*controlv1.InvokeResponse); ok {
		if result.Generation == 0 || len(result.RequestId) > 128 || !identifier.MatchString(result.RequestId) ||
			len(result.ComponentSha256) != 32 || result.Reply == nil || len(result.Reply) > 65536 {
			return ErrControl
		}
	}
	if result, ok := m.(*controlv1.QueryPublicResponse); ok {
		if result.Generation == 0 || len(result.RequestId) > 128 || !identifier.MatchString(result.RequestId) ||
			!validCommitment(result.ReleaseSha256) || !validCommitment(result.ActivationSha256) ||
			bytes.Equal(result.ReleaseSha256, result.ActivationSha256) || result.Reply == nil || len(result.Reply) > 65536 {
			return ErrControl
		}
	}
	status, _ := m.(*controlv1.Status)
	if activity, ok := m.(*controlv1.Activity); ok {
		status = activity.Status
		if status == nil || activity.ReservedSlots > 256 || activity.ReservedSlots > status.ActiveJobs ||
			(activity.LocalPaper && (status.Capabilities != 15 || status.State != controlv1.Status_STATE_READY)) {
			return ErrControl
		}
	}
	if status != nil {
		if status.Major != Major {
			return ErrVersion
		}
		if status.Capabilities & ^uint32(511) != 0 || status.Generation == 0 || status.State == controlv1.Status_STATE_UNSPECIFIED ||
			len(status.Profile) > 64 || !identifier.MatchString(status.Profile) {
			return ErrControl
		}
	}
	return nil
}

func validCommitment(raw []byte) bool {
	return len(raw) == 32 && [32]byte(raw) != [32]byte{}
}

type selectionBinding interface {
	GetGeneration() uint64
	GetDeploymentId() string
	GetSelectionSha256() []byte
}

type selectionRequest interface {
	ControlRequest
	selectionBinding
}

type selectionReply interface {
	proto.Message
	selectionBinding
	GetRequestId() string
}

func checkSelection(req selectionRequest, reply selectionReply) error {
	if CheckRequest(req) != nil || checkControl(reply) != nil ||
		reply.GetRequestId() != req.GetHeader().RequestId || reply.GetGeneration() != req.GetGeneration() ||
		reply.GetDeploymentId() != req.GetDeploymentId() || !bytes.Equal(reply.GetSelectionSha256(), req.GetSelectionSha256()) {
		return ErrControl
	}
	return nil
}

// CheckReservation binds the ordered receipt commitments to the request.
// The daemon separately verifies the underlying signatures and slot order.
func CheckReservation(req *controlv1.ReservePlacementRequest, reply *controlv1.ReservePlacementResponse) error {
	if checkSelection(req, reply) != nil || req.Standby != (len(reply.ReceiptSha256) == 4) {
		return ErrControl
	}
	return nil
}

// CheckPreparedLaunch binds the packet to this RPC. The routing verifier
// independently checks the evidence and its activation commitment.
func CheckPreparedLaunch(req *controlv1.PrepareLaunchRequest, reply *controlv1.PrepareLaunchResponse) error {
	return checkSelection(req, reply)
}

// CheckCommittedLaunch binds a confirmation to the exact approved bytes.
func CheckCommittedLaunch(req *controlv1.CommitLaunchRequest, reply *controlv1.CommitLaunchResponse) error {
	if checkSelection(req, reply) != nil || !bytes.Equal(req.ActivationSha256, reply.ActivationSha256) ||
		sha256.Sum256(req.ActivationApproval) != [32]byte(reply.ApprovalSha256) {
		return ErrControl
	}
	return nil
}
