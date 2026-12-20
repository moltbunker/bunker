package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type Client struct {
	v1.ControlClient
	conn *grpc.ClientConn
	ep   endpoint
	role string
	last atomic.Pointer[string]
}

// LastRequest is the ID of the request that this client made a header for
// last. The node keeps its record of a failed request under it.
func (c *Client) LastRequest() string {
	if id := c.last.Load(); id != nil {
		return *id
	}
	return ""
}

func Dial(ctx context.Context, dir, role string) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ep, err := locate(dir, false)
	if err != nil || !owned(ep.path, os.ModeSocket|0600) {
		return nil, ErrLocal
	}
	if _, err := ep.key(role, false); err != nil {
		return nil, ErrLocal
	}
	c := &Client{ep: ep, role: role}
	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		if !owned(ep.path, os.ModeSocket|0600) {
			return nil, ErrLocal
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", ep.path)
	}
	c.conn, err = grpc.NewClient("passthrough:///bunker-local",
		grpc.WithContextDialer(dial), grpc.WithTransportCredentials(localCredentials{}), rpc.ControlDialOption(),
		grpc.WithUnaryInterceptor(c.unary), grpc.WithStreamInterceptor(c.stream), grpc.WithDisableRetry())
	if err != nil {
		return nil, ErrLocal
	}
	c.ControlClient = v1.NewControlClient(c.conn)
	return c, nil
}
func (c *Client) Close() error { return c.conn.Close() }

// Reachable reports whether a node listens on the control socket of dir. A
// node at its connection limit accepts a connection and closes it at once, so
// this tells a busy node from one that is off.
func Reachable(dir string) bool {
	ep, err := locate(dir, false)
	if err != nil || !owned(ep.path, os.ModeSocket|0600) {
		return false
	}
	conn, err := (&net.Dialer{Timeout: time.Second}).Dial("unix", ep.path)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
func (c *Client) Header(id string) *v1.Header {
	if id == "" {
		id = rand.Text()
	}
	c.last.Store(&id)
	return &v1.Header{Major: rpc.Major, Profile: c.ep.profile, RequestId: id}
}

func (c *Client) issue(ctx context.Context) (secret, *v1.ChallengeResponse, error) {
	key, err := c.ep.key(c.role, false)
	if err != nil {
		return secret{}, nil, ErrLocal
	}
	defer clear(key[:])
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// The challenge is not the caller's request. Its ID is not remembered.
	req := &v1.ChallengeRequest{Header: &v1.Header{Major: rpc.Major, Profile: c.ep.profile, RequestId: rand.Text()}, ClientId: c.role}
	res, err := c.Challenge(ctx, req)
	if err != nil {
		return secret{}, nil, err
	}
	now := uint64(time.Now().Unix())
	if res == nil || len(res.Nonce) != 32 || res.Generation == 0 || res.ExpiresAtUnix <= now || res.ExpiresAtUnix > now+uint64(challengeTTL/time.Second) {
		return secret{}, nil, denied
	}
	expected, err := challengeMAC(key, req, res)
	if err != nil || !hmac.Equal(expected, res.ServerProof) {
		return secret{}, nil, denied
	}
	return key, res, nil
}

// The daemon boot comes from this call's authenticated challenge. A watch
// resume position can refer to an older boot, even on a fresh connection.
type signedRequest struct {
	rpc.ControlRequest
	generation uint64
}

// Check the selected boot against the challenge before signing a CLI request.
func cliBoot(method string, req rpc.ControlRequest) (uint64, bool) {
	switch method {
	case v1.Control_ServePublicReader_FullMethodName:
		r, _ := req.(*v1.PublicReaderRequest)
		return r.GetGeneration(), true
	case v1.Control_Workflow_FullMethodName:
		r, _ := req.(*v1.WorkflowRequest)
		return r.GetGeneration(), true
	case v1.Control_ReservePlacement_FullMethodName:
		r, _ := req.(*v1.ReservePlacementRequest)
		return r.GetGeneration(), true
	case v1.Control_PrepareLaunch_FullMethodName:
		r, _ := req.(*v1.PrepareLaunchRequest)
		return r.GetGeneration(), true
	case v1.Control_RecoveryKit_FullMethodName:
		r, _ := req.(*v1.RecoveryKitRequest)
		return r.GetGeneration(), true
	case v1.Control_CommitLaunch_FullMethodName:
		r, _ := req.(*v1.CommitLaunchRequest)
		return r.GetGeneration(), true
	}
	return 0, false
}

func (c *Client) authenticated(ctx context.Context, method string, value any) (*signedRequest, error) {
	req, ok := value.(rpc.ControlRequest)
	if !ok || rpc.CheckRequest(req) != nil || req.GetHeader().Profile != c.ep.profile {
		return nil, denied
	}
	if method == v1.Control_GetProviderStatus_FullMethodName {
		if _, ok := req.(*v1.StatusRequest); !ok || capabilities(c.role)&required(method) == 0 {
			return nil, denied
		}
	}
	if method == v1.Control_GetNodeReview_FullMethodName {
		if _, ok := req.(*v1.StatusRequest); !ok || c.role != "cli" && c.role != "desktop" {
			return nil, denied
		}
	}
	provider, isProvider := req.(*v1.ProviderControlRequest)
	if isProvider != (method == v1.Control_ProviderControl_FullMethodName) || isProvider && !providerRole(c.role, provider.Action) {
		return nil, denied
	}
	if harnessRole(c.role) != (method == v1.Control_RunHarness_FullMethodName) {
		return nil, denied
	}
	if agent, allowed := agentAccess(method, c.role, req); agent && !allowed {
		return nil, status.Error(codes.PermissionDenied, "client scope does not permit this operation")
	}
	boot, cliOnly := cliBoot(method, req)
	local, isInvocation := req.(*v1.InvokeRequest)
	localRead := method == v1.Control_QueryLocalPaper_FullMethodName
	if localRead && (!isInvocation || !validLocalPaperInput(local)) {
		return nil, denied
	}
	if _, call := req.(*v1.WorkflowRequest); call != (method == v1.Control_Workflow_FullMethodName) {
		return nil, denied
	}
	observation, report := req.(*v1.AvailabilityRequest)
	if report != (method == v1.Control_GetAvailability_FullMethodName) {
		return nil, denied
	}
	snapshot, desktopRead := req.(*v1.LaunchSnapshotRequest)
	if desktopRead != (method == v1.Control_GetLaunchSnapshot_FullMethodName) {
		return nil, denied
	}
	if cliOnly && c.role != "cli" || (desktopRead || localRead) && c.role != "desktop" ||
		report && c.role != "cli" && c.role != "desktop" {
		return nil, status.Error(codes.PermissionDenied, "client scope does not permit this operation")
	}
	key, res, err := c.issue(ctx)
	if err != nil {
		if harnessRole(c.role) && status.Code(err) == codes.Unauthenticated {
			return nil, ErrHarnessAuth
		}
		return nil, err
	}
	defer clear(key[:])
	if isProvider && provider.Generation != res.Generation || cliOnly && boot != res.Generation || desktopRead && snapshot.Generation != res.Generation ||
		report && observation.Generation != res.Generation || localRead && local.Generation != res.Generation {
		return nil, unavailable
	}
	copy := proto.Clone(req).(rpc.ControlRequest)
	h := copy.GetHeader()
	h.Nonce = res.Nonce
	h.Proof, err = requestMAC(key, res.ServerProof, method, copy)
	if err != nil {
		return nil, err
	}
	return &signedRequest{ControlRequest: copy, generation: res.Generation}, nil
}

// The codec checks shape and bounds. Bind successful snapshots to the
// exact profile, boot and local role before returning them to the caller.
func (c *Client) checkSnapshot(method string, generation uint64, reply any) error {
	var s *v1.Status
	switch method {
	case v1.Control_GetStatus_FullMethodName, v1.Control_Watch_FullMethodName:
		s, _ = reply.(*v1.Status)
	case v1.Control_GetActivity_FullMethodName, v1.Control_WatchActivity_FullMethodName:
		a, _ := reply.(*v1.Activity)
		s = a.GetStatus()
		if a.GetLocalPaper() && (c.role != "desktop" || s.GetState() != v1.Status_STATE_READY) {
			s = nil
		}
	case v1.Control_WatchAgents_FullMethodName:
		return c.checkAgentCall(generation, nil, reply)
	default:
		return nil
	}
	scope := capabilities(c.role)
	if s == nil || generation == 0 || s.Generation != generation || s.Profile != c.ep.profile ||
		scope&required(method) == 0 || s.Capabilities != scope {
		if m, ok := reply.(proto.Message); ok && m.ProtoReflect().IsValid() {
			proto.Reset(m)
		}
		return denied
	}
	return nil
}

func (c *Client) unary(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
	ctx, cancel := context.WithTimeout(ctx, unaryTimeout(method, 10*time.Second))
	defer cancel()
	if method == v1.Control_Challenge_FullMethodName {
		return invoke(ctx, method, req, reply, cc, opts...)
	}
	signed, err := c.authenticated(ctx, method, req)
	if err != nil {
		return err
	}
	if q, ok := signed.ControlRequest.(*v1.PrivateStorageRequest); ok {
		defer clearStorageKeys(q)
	}
	if err := invoke(ctx, method, signed.ControlRequest, reply, cc, opts...); err != nil {
		return err
	}
	switch request := signed.ControlRequest.(type) {
	case *v1.PrivateStorageRequest:
		r, _ := reply.(*v1.PrivateStorageReply)
		if rpc.CheckPrivateStorageReply(r) != nil || r.RequestId != request.Header.RequestId {
			err = denied
		}
	case *v1.LocalPaymentRequest:
		r, _ := reply.(*v1.LocalPaymentReply)
		err = checkLocalPaymentReply(request, r, signed.generation, c.role)
	case *v1.WalletQuery, *v1.WalletQuoteRequest, *v1.WalletAction, *v1.WalletRefundRequest:
		r, _ := reply.(*v1.WalletSnapshot)
		err = checkWalletReply(walletAction(method), request, r, signed.generation)
	case *v1.DeploymentTermsRequest:
		r, _ := reply.(*v1.DeploymentTermsReply)
		err = checkDeploymentTermsReply(request, r, signed.generation)
	case *v1.HarnessRequest:
		r, _ := reply.(*v1.HarnessReply)
		err = checkHarnessReply(request, r)
	case *v1.BuildStatusRequest:
		r, _ := reply.(*v1.BuildStatus)
		err = checkBuildStatus(request, r, signed.generation)
	case *v1.ValidateManifestRequest, *v1.VerifyPlanRequest,
		*v1.VerifyReleaseRequest, *v1.VerifyActivationRequest,
		*v1.ReviewPaperBuildRequest, *v1.ProposePaperBuildRequest,
		*v1.VerifyPaperBuildRequest, *v1.MeasureBuilderRequest,
		*v1.ApplyPaperBuildRequest:
		err = checkPaperReply(request, reply)
	case *v1.PrepareWasmReleaseRequest:
		r, _ := reply.(*v1.WasmReleaseDraft)
		err = checkWasmReleaseReply(request, r)
	case *v1.WasmReaderRequest:
		r, _ := reply.(*v1.WasmReaderReply)
		err = checkWasmReaderReply(request, r, signed.generation)
	case *v1.ProviderControlRequest:
		r, _ := reply.(*v1.ProviderControlReply)
		err = rpc.CheckProviderControl(request, r)
	case *v1.BuildGitHubRequest, *v1.CheckFollowsRequest:
		err = checkGitHubReply(request, reply, c.ep.dir)
	case *v1.BuildProjectRequest:
		r, _ := reply.(*v1.ProjectBuildReply)
		err = checkProjectBuildReply(request, r)
	case *v1.DiagnosticsRequest:
		r, _ := reply.(*v1.DiagnosticsReply)
		err = checkDiagnosticsReply(request, r, signed.generation)
	case *v1.ReportRequest:
		r, _ := reply.(*v1.ReportPage)
		err = checkReportPage(request, r, signed.generation)
	case *v1.CreateProjectRequest:
		r, _ := reply.(*v1.CreateProjectReply)
		err = checkProjectReply(request, r)
	case *v1.RecoveryKitRequest, *v1.OpenOwnerRequest:
		r, _ := reply.(*v1.OwnerReply)
		if r.GetRequestId() != request.GetHeader().RequestId || len(r.GetOwner()) != 32 {
			err = denied
		}
	case *v1.OwnerAgentRequest:
		err = c.checkAgentCall(signed.generation, request, reply)
		r, _ := reply.(*v1.AgentReply)
		if !bytes.Equal(r.GetAgent().GetOwner(), request.Owner) {
			err = denied
		}
	case *v1.BuildAgentRequest, *v1.InspectBuildRequest, *v1.TestBuildRequest:
		err = checkBuildReply(request, reply)
	case *v1.PrepareAgentRequest, *v1.AgentRequest, *v1.SignedAgentRequest, *v1.ChangeAgentRequest, *v1.QueryAgentRequest, *v1.AgentDataRequest:
		err = c.checkAgentCall(signed.generation, signed.ControlRequest, reply)
	case *v1.StatusRequest:
		switch method {
		case v1.Control_ListAgents_FullMethodName:
			err = c.checkAgentCall(signed.generation, request, reply)
		case v1.Control_GetNodeReview_FullMethodName:
			s, _ := reply.(*v1.NodeReview)
			if rpc.CheckNodeReview(s) != nil || s.Generation != signed.generation || s.Profile != c.ep.profile {
				err = denied
			}
		case v1.Control_GetProviderStatus_FullMethodName:
			s, _ := reply.(*v1.ProviderStatus)
			if rpc.CheckProviderStatus(s) != nil || s.Generation != signed.generation || s.Profile != c.ep.profile ||
				capabilities(c.role)&required(method) == 0 {
				err = denied
			}
		default:
			return c.checkSnapshot(method, signed.generation, reply)
		}
	case *v1.WorkflowRequest:
		response, _ := reply.(*v1.WorkflowReply)
		err = rpc.CheckWorkflow(request, response)
	case *v1.InvokeRequest:
		if method == v1.Control_QueryLocalPaper_FullMethodName {
			response, _ := reply.(*v1.InvokeResponse)
			if response.GetGeneration() != signed.generation || response.GetRequestId() != request.Header.RequestId ||
				hex.EncodeToString(response.GetComponentSha256()) != paper.ComponentSHA256 ||
				!paper.ValidReply(invocationRoute(request.Route), response.GetReply()) {
				err = denied
			}
		}
	case *v1.AvailabilityRequest:
		response, _ := reply.(*v1.Availability)
		err = rpc.CheckAvailability(request, response)
	case *v1.LaunchSnapshotRequest:
		response, _ := reply.(*v1.LaunchSnapshot)
		var snapshot *v1.LaunchSnapshot
		snapshot, err = rpc.CheckLaunchSnapshot(request, response, time.Now())
		if err == nil && snapshot != response {
			proto.Reset(response)
			proto.Merge(response, snapshot)
		}
	case *v1.InspectRequest:
		response, _ := reply.(*v1.Deployment)
		var snapshot *v1.Deployment
		snapshot, err = rpc.DeploymentSnapshot(response, time.Now())
		if err == nil {
			if snapshot.DeploymentId != request.DeploymentId || snapshot.ReleaseSha256 != nil && c.role != "cli" {
				err = denied
			} else if snapshot != response {
				proto.Reset(response)
				proto.Merge(response, snapshot)
			}
		}
	case *v1.DeployRequest:
		response, _ := reply.(*v1.Deployment)
		if _, err = rpc.DeploymentSnapshot(response, time.Now()); err == nil &&
			(response.ReleaseSha256 != nil || !bytes.Equal(response.PlanSha256, request.PlanSha256)) {
			err = denied
		}
	case *v1.ReservePlacementRequest:
		response, _ := reply.(*v1.ReservePlacementResponse)
		err = rpc.CheckReservation(request, response)
	case *v1.PrepareLaunchRequest:
		response, _ := reply.(*v1.PrepareLaunchResponse)
		if err = rpc.CheckPreparedLaunch(request, response); err == nil {
			inspect := routing.InspectLaunchPacket
			if request.Standby {
				inspect = routing.InspectHandoverPacket
			}
			_, err = inspect(response.Packet, request.DeploymentId, [32]byte(request.SelectionSha256), [32]byte(response.ActivationSha256), time.Now())
		}
	case *v1.CommitLaunchRequest:
		response, _ := reply.(*v1.CommitLaunchResponse)
		err = rpc.CheckCommittedLaunch(request, response)
	default:
		return c.checkSnapshot(method, signed.generation, reply)
	}
	if err != nil || ctx.Err() != nil {
		if m, ok := reply.(proto.Message); ok && m.ProtoReflect().IsValid() {
			proto.Reset(m)
		}
		if ctx.Err() != nil {
			return status.FromContextError(ctx.Err()).Err()
		}
		return denied
	}
	return nil
}

type watchStream struct {
	grpc.ClientStream
	client *Client
	ctx    context.Context
	cancel context.CancelFunc
	method string
	// gRPC permits a sender and receiver to run concurrently. Only the
	// single signed WatchRequest can establish this stream's generation.
	generation atomic.Uint64
	reader     atomic.Pointer[v1.PublicReaderRequest]
}

func (s *watchStream) SendMsg(m any) error {
	signed, err := s.client.authenticated(s.ctx, s.method, m)
	if err == nil {
		if s.generation.CompareAndSwap(0, signed.generation) {
			if q, ok := signed.ControlRequest.(*v1.PublicReaderRequest); ok {
				s.reader.Store(q)
			}
			err = s.ClientStream.SendMsg(signed.ControlRequest)
		} else {
			err = denied
		}
	}
	if err != nil {
		s.cancel()
	}
	return err
}
func (s *watchStream) RecvMsg(m any) error {
	err := s.ClientStream.RecvMsg(m)
	if err == nil {
		if s.method == v1.Control_ServePublicReader_FullMethodName {
			r, _ := m.(*v1.PublicReaderReady)
			err = checkPublicReader(s.reader.Swap(nil), r)
		} else {
			err = s.client.checkSnapshot(s.method, s.generation.Load(), m)
		}
	}
	if err != nil {
		s.cancel()
	}
	return err
}
func (c *Client) stream(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, start grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	if method != v1.Control_Watch_FullMethodName && method != v1.Control_WatchActivity_FullMethodName && method != v1.Control_WatchAgents_FullMethodName && method != v1.Control_ServePublicReader_FullMethodName {
		return nil, errors.New("unsupported control stream")
	}
	ctx, cancel := context.WithCancel(ctx)
	stream, err := start(ctx, desc, cc, method, opts...)
	if err != nil {
		cancel()
		return nil, err
	}
	return &watchStream{ClientStream: stream, client: c, ctx: ctx, cancel: cancel, method: method}, nil
}
