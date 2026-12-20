// Package rpc validates local wire messages before they enter the application.
// Control RPCs and worker frames have different audiences and transports.
package rpc

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/rpc/workerv1"
)

const (
	Major             = 1
	MaxControlBytes   = 512 << 10
	MaxWorkerBytes    = 8 << 20
	MaxEffects        = 64
	maxLaunchPacket   = 32768
	maxLaunchApproval = 4096
)

var (
	ErrVersion   = errors.New("incompatible protocol version")
	ErrUnknown   = errors.New("unknown protocol field or enum value")
	ErrSize      = errors.New("message size outside allowed range")
	ErrFrame     = errors.New("invalid worker frame")
	identifier   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
	deploymentID = regexp.MustCompile(`^dep-[0-9a-f]{32}$`)
)

// CheckKnown inspects nested messages too. Proto3 otherwise preserves unrecognized
// fields and accepts out-of-range numbers for an open enum.
func CheckKnown(m proto.Message) error {
	if m == nil || !m.ProtoReflect().IsValid() {
		return ErrUnknown
	}
	return known(m.ProtoReflect(), 0)
}
func known(m protoreflect.Message, depth int) error {
	if depth >= 16 || len(m.GetUnknown()) != 0 {
		return ErrUnknown
	}
	var invalid error
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if f.IsMap() {
			invalid = ErrUnknown
			return false
		} // No maps in v1.
		check := func(value protoreflect.Value) error {
			switch f.Kind() {
			case protoreflect.EnumKind:
				if f.Enum().Values().ByNumber(value.Enum()) == nil {
					return ErrUnknown
				}
			case protoreflect.MessageKind:
				return known(value.Message(), depth+1)
			}
			return nil
		}
		if f.IsList() {
			list := v.List()
			for i := 0; i < list.Len() && invalid == nil; i++ {
				invalid = check(list.Get(i))
			}
		} else {
			invalid = check(v)
		}
		return invalid == nil
	})
	return invalid
}

type ControlRequest interface {
	proto.Message
	GetHeader() *controlv1.Header
}

func validSnapshotHeader(h *controlv1.Header, generation uint64) bool {
	return generation != 0 && validControlProof(h)
}

func validControlProof(h *controlv1.Header) bool {
	return h != nil && (len(h.Nonce) == 0 && len(h.Proof) == 0 || len(h.Nonce) == 32 && len(h.Proof) == sha256.Size)
}

// ValidRequestID reports whether the value can identify a control request.
func ValidRequestID(id string) bool { return len(id) <= 128 && identifier.MatchString(id) }

// CheckRequest checks a decoded value only. Use DecodeControl for bytes or
// ControlServerOptions for gRPC. The server still authenticates the session
// and checks profile, caller and action permissions independently.
func CheckRequest(req ControlRequest) error {
	if err := CheckKnown(req); err != nil {
		return err
	}
	h := req.GetHeader()
	if h.GetMajor() != Major {
		return ErrVersion
	}
	if len(h.Profile) > 64 || !identifier.MatchString(h.Profile) || !ValidRequestID(h.RequestId) {
		return errors.New("invalid request header")
	}
	if proto.Size(req) > controlLimit(req) {
		return ErrSize
	}
	switch q := req.(type) {
	case *controlv1.PrivateStorageRequest:
		return checkPrivateStorageRequest(q)
	case *controlv1.LocalPaymentRequest:
		return checkLocalPaymentRequest(q)
	case *controlv1.WalletQuery, *controlv1.WalletQuoteRequest, *controlv1.WalletAction, *controlv1.WalletRefundRequest:
		return checkWalletRequest(q)
	case *controlv1.BuildGitHubRequest, *controlv1.CheckFollowsRequest:
		return CheckGitHubRequest(q)
	case *controlv1.BuildProjectRequest:
		if !validControlProof(h) || !selectedPath(q.Directory) {
			return ErrControl
		}
		return nil
	case *controlv1.DeploymentTermsRequest:
		return CheckDeploymentTermsRequest(q)
	case *controlv1.HarnessRequest:
		return CheckHarnessRequest(q)
	case *controlv1.BuildStatusRequest:
		return CheckBuildStatusRequest(q)
	case *controlv1.PublicReaderRequest:
		return CheckPublicReaderRequest(q)
	case *controlv1.ValidateManifestRequest, *controlv1.VerifyPlanRequest,
		*controlv1.VerifyReleaseRequest, *controlv1.VerifyActivationRequest,
		*controlv1.ReviewPaperBuildRequest, *controlv1.ProposePaperBuildRequest,
		*controlv1.VerifyPaperBuildRequest, *controlv1.MeasureBuilderRequest,
		*controlv1.ApplyPaperBuildRequest:
		return CheckPaperRequest(q)
	case *controlv1.PrepareWasmReleaseRequest:
		return CheckWasmReleaseRequest(q)
	case *controlv1.WasmReaderRequest:
		return CheckWasmReaderRequest(q)
	case *controlv1.RecoveryKitRequest:
		return CheckRecoveryKitRequest(q)
	case *controlv1.DiagnosticsRequest:
		return CheckDiagnosticsRequest(q)
	case *controlv1.ReportRequest:
		return CheckReportRequest(q)
	case *controlv1.CreateProjectRequest:
		return CheckProjectRequest(q)
	case *controlv1.ProviderControlRequest:
		return CheckProviderControlRequest(q)
	case *controlv1.OpenOwnerRequest, *controlv1.OwnerAgentRequest, *controlv1.BuildAgentRequest, *controlv1.TestBuildRequest, *controlv1.InspectBuildRequest:
		return checkAuthoringRequest(q)
	case *controlv1.WorkflowRequest:
		return checkWorkflowRequest(q)
	case *controlv1.LaunchSnapshotRequest:
		if !validSnapshotHeader(h, q.Generation) {
			return ErrControl
		}
	case *controlv1.AvailabilityRequest:
		if !validSnapshotHeader(h, q.Generation) {
			return ErrControl
		}
	}
	if err := checkAgentRequest(req); err != nil {
		return err
	}
	if q, ok := req.(selectionBinding); ok {
		if q.GetGeneration() == 0 || !deploymentID.MatchString(q.GetDeploymentId()) || !validCommitment(q.GetSelectionSha256()) {
			return ErrControl
		}
	}
	if q, ok := req.(*controlv1.CommitLaunchRequest); ok {
		if !validCommitment(q.ActivationSha256) || bytes.Equal(q.ActivationSha256, q.SelectionSha256) ||
			len(q.ActivationApproval) == 0 || len(q.ActivationApproval) > maxLaunchApproval {
			return ErrControl
		}
	}
	if q, ok := req.(*controlv1.LockPlacementRequest); ok {
		if q.StartMs <= 0 || q.EndMs <= q.StartMs {
			return ErrControl
		}
		count := 3
		if q.HandoverMs != 0 {
			// Even the smallest supported clock error (1 ms) needs a
			// margin at both ends of each half-open serving window.
			if q.HandoverMs <= q.StartMs || q.HandoverMs >= q.EndMs ||
				q.HandoverMs-q.StartMs <= 2 || q.EndMs-q.HandoverMs <= 2 {
				return ErrControl
			}
			count = 4
		}
		if q.Generation == 0 || !deploymentID.MatchString(q.DeploymentId) ||
			len(q.ManifestYaml) == 0 || len(q.ManifestYaml) > 128<<10 ||
			len(q.PlanApproval) == 0 || len(q.PlanApproval) > 4096 ||
			len(q.ReleaseApproval) == 0 || len(q.ReleaseApproval) > 8192+128 ||
			!validCommitment(q.Owner) || !validCommitment(q.Agent) || !validCommitment(q.ReleaseSha256) ||
			q.ReleaseGeneration == 0 || len(q.Members) != count {
			return ErrControl
		}
		for _, m := range q.Members {
			if m == nil || !validCommitment(m.Provider) || len(m.Job) > 128 || !identifier.MatchString(m.Job) ||
				len(m.Lease) > 128 || !identifier.MatchString(m.Lease) || len(m.Addresses) < 1 || len(m.Addresses) > 2 {
				return ErrControl
			}
			for _, addr := range m.Addresses {
				if len(addr) == 0 || len(addr) > 64 {
					return ErrControl
				}
			}
		}
	}
	if q, ok := req.(*controlv1.QueryPublicRequest); ok {
		if q.Generation == 0 || len(q.Uri) == 0 || len(q.Uri) > 160 || !validCommitment(q.ActivationSha256) ||
			q.Route == controlv1.InvokeRequest_ROUTE_UNSPECIFIED || len(q.Payload) > 262144 {
			return ErrControl
		}
	}
	return nil
}

func checkFrame(f *workerv1.Frame) error {
	if err := CheckKnown(f); err != nil {
		return err
	}
	if f.Major != Major {
		return ErrVersion
	}
	if f.Generation == 0 || f.Body == nil {
		return ErrFrame
	}
	switch {
	case f.GetHello() != nil:
		if len(f.GetHello().Nonce) != 32 {
			return ErrFrame
		}
	case f.GetReady() != nil:
		if len(f.GetReady().Nonce) != 32 {
			return ErrFrame
		}
	case f.GetInvoke() != nil:
		req := f.GetInvoke()
		if req.RequestId == "" || req.Event.GetId() == "" || req.Event.Kind == workerv1.Event_KIND_UNSPECIFIED {
			return ErrFrame
		}
		// The program travels whole, or its stored compiled form is on
		// descriptor 3 and only its digest travels.
		if (len(req.Component) == 0) != (req.PreparedBytes != 0) || len(req.ComponentSha256) != sha256.Size {
			return ErrFrame
		}
		if req.Limits.GetWasmMemoryBytes() == 0 || req.Limits.Fuel == 0 || req.Limits.WallMs == 0 || req.Limits.EffectsPerEvent > MaxEffects || uint64(len(req.Snapshot)) > uint64(req.Limits.StateBytes) {
			return ErrFrame
		}
		if (req.Event.CausedBy != nil) != (req.Event.Kind == workerv1.Event_KIND_COMPLETION) || (req.Event.CausedBy != nil && req.Event.GetCausedBy() == "") {
			return ErrFrame
		}
		if sum := sha256.Sum256(req.Component); req.PreparedBytes == 0 && !bytes.Equal(req.ComponentSha256, sum[:]) {
			return ErrFrame
		}
	case f.GetPrepare() != nil:
		if len(f.GetPrepare().ComponentSha256) != sha256.Size || f.GetPrepare().ComponentBytes == 0 {
			return ErrFrame
		}
	case f.GetPrepared() != nil:
		done := f.GetPrepared()
		if (done.Failure == workerv1.Failure_FAILURE_UNSPECIFIED) != (len(done.Sha256) == sha256.Size && done.Bytes != 0) ||
			(done.Failure != workerv1.Failure_FAILURE_UNSPECIFIED && (len(done.Sha256) != 0 || done.Bytes != 0)) {
			return ErrFrame
		}
	case f.GetResult() != nil:
		res := f.GetResult()
		if res.RequestId == "" || (res.GetDecision() == nil && res.GetFailure() == workerv1.Failure_FAILURE_UNSPECIFIED) {
			return ErrFrame
		}
		if len(res.GetDecision().GetEffects()) > MaxEffects {
			return ErrSize
		}
		for _, effect := range res.GetDecision().GetEffects() {
			if effect.GetKind() == workerv1.Effect_KIND_UNSPECIFIED {
				return ErrFrame
			}
		}
	default:
		return ErrFrame
	}
	return nil
}

// boundFields rejects excessive repeated fields and duplicate singular fields
// before the decoder can allocate one object per element. Deterministic
// field order keeps all elements of each list contiguous.
func boundFields(b []byte, schema protoreflect.MessageDescriptor) error {
	var last protowire.Number
	var count int
	limit := MaxEffects
	switch schema.FullName() {
	case "bunker.control.v1.LockPlacementRequest", "bunker.control.v1.ReservePlacementResponse":
		limit = 4
	case "bunker.control.v1.PlacementTarget":
		limit = 2
	}
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return ErrFrame
		}
		fd := schema.Fields().ByNumber(num)
		if fd == nil {
			return ErrUnknown
		}
		if num < last || (num == last && !fd.IsList()) {
			return ErrFrame
		}
		if num != last {
			count = 0
		}
		last = num
		if fd.IsList() {
			count++
			fieldLimit := limit
			switch fd.FullName() {
			case "bunker.control.v1.HarnessReply.languages":
				fieldLimit = 6
			case "bunker.control.v1.NodeReview.releases":
				fieldLimit = maxReviewReleases
			case "bunker.control.v1.NodeReview.grants":
				fieldLimit = maxReviewGrants
			case "bunker.control.v1.Agent.routes":
				fieldLimit = maxAgentRoutes
			case "bunker.control.v1.PrepareWasmReleaseRequest.additional_routes":
				fieldLimit = maxAgentRoutes - 1 // The receipt supplies the first route.
			case "bunker.control.v1.Agent.clones", "bunker.control.v1.PrepareWasmReleaseRequest.providers",
				"bunker.control.v1.PrepareWasmReleaseRequest.spares":
				fieldLimit = agentCloneCount
			}
			if count > fieldLimit {
				return ErrSize
			}
		}
		b = b[n:]
		switch typ {
		case protowire.BytesType:
			body, size := protowire.ConsumeBytes(b)
			if size < 0 {
				return ErrFrame
			}
			// Reject oversized input before protobuf copies it.
			switch fd.FullName() {
			case "bunker.control.v1.WorkflowRequest.packet":
				if len(body) > MaxWorkflowPacket {
					return ErrSize
				}
			case "bunker.control.v1.WorkflowReply.reply":
				if len(body) > MaxWorkflowReply {
					return ErrSize
				}
			case "bunker.control.v1.PrepareLaunchResponse.packet":
				if len(body) > maxLaunchPacket {
					return ErrSize
				}
			case "bunker.control.v1.CommitLaunchRequest.activation_approval":
				if len(body) > maxLaunchApproval {
					return ErrSize
				}
			}
			if fd.Kind() == protoreflect.MessageKind {
				if err := boundFields(body, fd.Message()); err != nil {
					return err
				}
			}
			b = b[size:]
		case protowire.VarintType:
			_, size := protowire.ConsumeVarint(b)
			if size < 0 {
				return ErrFrame
			}
			b = b[size:]
		default:
			return ErrFrame
		}
	}
	return nil
}

// ReadFrame checks a bounded, single-launch worker stream. Message order and
// request/response matching are enforced by the supervisor.
func ReadFrame(r io.Reader, generation uint64) (*workerv1.Frame, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, fmt.Errorf("read worker frame length: %w", err)
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > MaxWorkerBytes {
		return nil, ErrSize
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, fmt.Errorf("read worker frame body: %w", err)
	}
	var f workerv1.Frame
	if err := boundFields(data, f.ProtoReflect().Descriptor()); err != nil {
		return nil, err
	}
	if err := (proto.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("decode worker frame: %w", err)
	}
	if err := checkFrame(&f); err != nil {
		return nil, err
	}
	if f.Generation != generation {
		return nil, ErrFrame
	}
	// This local schema has no maps or floats. Both pinned implementations
	// emit one ordered encoding. It is not the format for signed peer records.
	encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(&f)
	if err != nil || !bytes.Equal(data, encoded) {
		return nil, ErrFrame
	}
	return &f, nil
}

func WriteFrame(w io.Writer, f *workerv1.Frame) error {
	if err := checkFrame(f); err != nil {
		return err
	}
	size := proto.Size(f)
	if size > MaxWorkerBytes {
		return ErrSize
	}
	buf := make([]byte, 4, 4+size)
	binary.BigEndian.PutUint32(buf, uint32(size))
	buf, err := (proto.MarshalOptions{Deterministic: true}).MarshalAppend(buf, f)
	if err != nil {
		return fmt.Errorf("encode worker frame: %w", err)
	}
	n, err := w.Write(buf)
	if err != nil {
		return fmt.Errorf("send worker frame: %w", err)
	}
	if n != len(buf) {
		return io.ErrShortWrite
	}
	return nil
}
