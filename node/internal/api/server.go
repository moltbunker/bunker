package api

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/observe"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/wallet"
	"bunker.local/node/internal/workflow"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

// Config is populated exclusively by the daemon composition root.
type Config struct {
	// Observe gets a record of every authenticated call. Nil keeps none.
	Observe  *observe.Recorder
	Dir      string
	State    *storage.Store
	Owner    identity.Owner
	Peers    func() uint32
	Capacity *scheduler.Scheduler
	// DrainProvider closes live provider admission and returns in-memory
	// lease holds. It must be idempotent and preserve durable obligations.
	DrainProvider    func()
	DesktopLifecycle bool
	// DesktopLaunch opts this boot into a read-only view of the single
	// configured requester. It never grants desktop the CLI's methods.
	DesktopLaunch bool
	// DesktopAvailability permits read-only observations from the configured
	// local reader or standby for this boot. It never grants public queries.
	DesktopAvailability bool
	// DesktopReview permits this boot's local diagnostic read only. The
	// source returns an owned projection without profile or generation.
	DesktopReview bool
	NodeReview    func(context.Context) (*v1.NodeReview, error)
	// DesktopPaper opts the desktop into local reference reads for this boot.
	// This cannot authorize remote queries or the general CLI invocation API.
	DesktopPaper bool
	Paper        paper.Service
	PublicReader PublicReader
	// Agents hosts signed agents for this boot. Nil on a node that cannot.
	Agents          AgentHost
	OwnerService    OwnerService
	Builder         Builder
	Diagnostics     func(context.Context) (*v1.DiagnosticsReply, error)
	GitHub          GitHubProjects
	ProviderControl func(context.Context, *v1.ProviderControlRequest) (*v1.ProviderControlReply, error)
	// ProviderControlOnly restricts a stopped-profile maintenance session.
	ProviderControlOnly bool
	Harness             *HarnessConfig
	WalletSimulation    *wallet.Simulation
	PrivateStorage      func(context.Context, *v1.PrivateStorageRequest) (*v1.PrivateStorageReply, error)
	LocalPayment        func(context.Context, *v1.LocalPaymentRequest) (*v1.LocalPaymentReply, error)
	// LocalPaymentSponsored is set from the immutable, verified deployment
	// manifest. Only this mode requires wallet authorization for every call.
	LocalPaymentSponsored bool
	LocalPricePerSlotWei  string
	PaperBuild            bool
	ApplyPaperBuild       func(context.Context, *v1.ApplyPaperBuildRequest) (*v1.PaperBuildResult, error)
	// WasmReader restricts this server to the dedicated reader method.
	WasmReader func(context.Context, *v1.WasmReaderRequest) (*v1.WasmReaderReply, error)
	// Workflow is set only for a trusted local executor. A CLI proof does
	// not confer the agent's policy grant or the owner's approval.
	Workflow *workflow.Service
	// Each source describes a single authorized local role. An enrolled
	// reader and standby may observe different signed schedules.
	ReaderAvailability  AvailabilitySource
	StandbyAvailability AvailabilitySource
	// ReservePlacement is installed only by an explicitly configured hybrid
	// requester. It verifies the durable lock and returns receipt digests.
	ReservePlacement func(ctx context.Context, caller, deployment string, digest [32]byte) ([3][32]byte, error)
	// Handover binds requester operations to the selected four-member profile.
	Handover bool
	// ReserveHandover requires the separate four-member selection and
	// an explicit standby request. It cannot replace a fixed reservation.
	ReserveHandover func(ctx context.Context, caller, deployment string, digest [32]byte) ([4][32]byte, error)
	// Launch operations share the requester's reservation slot. Preparation
	// returns public evidence only. Commit needs a separate owner signature.
	PrepareLaunch func(ctx context.Context, caller, deployment string, selection [32]byte) (activation [32]byte, packet []byte, err error)
	CommitLaunch  func(ctx context.Context, caller, deployment string, selection, activation [32]byte, approval []byte) error
	// InspectLaunch reads an existing decision for the dedicated requester.
	// It may run concurrently with placement calls and cannot start probes.
	InspectLaunch func(ctx context.Context, caller, deployment string) (LaunchStatus, error)
	// A foreground requester is dedicated to one deployment. Cancelling
	// that intent seals this session after releasing its durable local hold.
	RequesterDeployment string
}

type Server struct {
	grpc    *grpc.Server
	service *control
	done    chan error
	stop    sync.Once
}
type control struct {
	report        diagnosticReport
	paperSessions paperSessions
	builds        buildOperations
	v1.UnimplementedControlServer
	cfg         Config
	auth        *auth
	halt        chan struct{}
	stopOnce    sync.Once
	watches     chan struct{}
	invocations invocationBook

	sampleMu      sync.Mutex
	reviewMu      sync.Mutex
	mu            sync.Mutex
	cursor        uint64
	draining      bool
	reservation   *placementReservation
	changed       chan struct{}
	peers         uint32
	localJobs     uint32
	reservedSlots uint32
	publicReads   uint32
	workflowJobs  uint32
	buildJobs     uint32
	previews      map[previewID]planPreview
	approvals     map[string]approval
	commits       chan struct{}
}
type callerKey struct{}
type roleKey struct{}

// Start requires an exclusively locked private profile. It creates no IP
// listeners. A transport startup failure must prevent a ready announcement.
func Start(cfg Config) (*Server, error) {
	if cfg.State == nil || cfg.State.Generation() == 0 {
		return nil, ErrLocal
	}
	ep, err := locate(cfg.Dir, true)
	if err != nil {
		return nil, err
	}
	a := &auth{profile: ep.profile, generation: cfg.State.Generation(), now: time.Now, keys: map[string]secret{}, active: map[[32]byte]grant{}}
	a.desktopAvailability = cfg.DesktopAvailability
	a.desktopReview = cfg.DesktopReview
	a.providerControl, a.providerControlOnly = cfg.ProviderControl != nil, cfg.ProviderControlOnly
	a.readerOnly = cfg.WasmReader != nil
	a.paperOnly = cfg.ApplyPaperBuild != nil
	a.walletOnly = cfg.WalletSimulation != nil
	a.desktopPaper = cfg.DesktopPaper && cfg.Paper != nil
	if err := a.enroll(ep, cfg); err != nil {
		a.clear()
		return nil, ErrLocal
	}
	listener, err := ep.listen()
	if err != nil {
		a.clear()
		return nil, err
	}
	c := &control{cfg: cfg, auth: a, halt: make(chan struct{}), watches: make(chan struct{}, 16),
		cursor: 1, changed: make(chan struct{}), previews: map[previewID]planPreview{}, approvals: map[string]approval{}, commits: make(chan struct{}, 1)}
	opts := append(rpc.ControlServerOptions(), grpc.Creds(localCredentials{}), grpc.UnaryInterceptor(c.unary),
		grpc.MaxConcurrentStreams(16), grpc.MaxHeaderListSize(8192), grpc.ConnectionTimeout(3*time.Second), grpc.WaitForHandlers(true),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: 30 * time.Second, MaxConnectionAge: time.Minute, MaxConnectionAgeGrace: 16 * time.Minute}))
	s := &Server{grpc: grpc.NewServer(opts...), service: c, done: make(chan error, 1)}
	v1.RegisterControlServer(s.grpc, c)
	go s.serve(&limitedListener{listener, make(chan struct{}, 32)})
	return s, nil
}
func (s *Server) serve(l net.Listener) {
	err := s.grpc.Serve(l)
	if errors.Is(err, grpc.ErrServerStopped) {
		err = nil
	}
	s.done <- err
	close(s.done)
}
func (s *Server) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return nil
	case <-s.service.halt:
		return nil
	case err := <-s.done:
		if err != nil {
			return ErrLocal
		}
		return nil
	}
}
func (s *Server) Shutdown(ctx context.Context) error {
	var result error
	s.stop.Do(func() {
		s.service.signalStop()
		complete := make(chan struct{})
		go func() { s.grpc.GracefulStop(); close(complete) }()
		select {
		case <-complete:
		case <-ctx.Done():
			s.grpc.Stop()
			<-complete
			result = ctx.Err()
		}
		s.service.builds.jobs.Wait()
		s.service.paperSessions.close()
		s.service.auth.clear()
	})
	return result
}
func (c *control) signalStop() {
	c.stopOnce.Do(func() {
		close(c.halt)
		c.cancelReservation("", "")
		c.invocations.stop()
	})
}

// Each operation still shares one short-lived grant and the caller's
// original deadline across all of its peer exchanges.
func unaryTimeout(method string, fallback time.Duration) time.Duration {
	switch method {
	case v1.Control_LocalPayment_FullMethodName, v1.Control_Workflow_FullMethodName, v1.Control_QueryPublic_FullMethodName, v1.Control_ReservePlacement_FullMethodName,
		v1.Control_PrepareLaunch_FullMethodName, v1.Control_CommitLaunch_FullMethodName,
		v1.Control_PrepareAgent_FullMethodName, v1.Control_EnrollAgent_FullMethodName, v1.Control_ProveAgent_FullMethodName,
		v1.Control_ActivateAgent_FullMethodName, v1.Control_ChangeAgent_FullMethodName, v1.Control_QueryAgent_FullMethodName,
		v1.Control_PlanAgentData_FullMethodName, v1.Control_InspectBuild_FullMethodName, v1.Control_ProviderControl_FullMethodName,
		v1.Control_PrepareWasmRelease_FullMethodName:
		return challengeTTL
	case v1.Control_RunHarness_FullMethodName, v1.Control_PrivateStorage_FullMethodName:
		return 15 * time.Minute
	case v1.Control_ApplyPaperBuild_FullMethodName:
		return 7 * time.Minute
	case v1.Control_ReviewPaperBuild_FullMethodName, v1.Control_VerifyPaperBuild_FullMethodName:
		return 100 * time.Second
	case v1.Control_MeasureBuilder_FullMethodName:
		return 120 * time.Second
	case v1.Control_ReadWasm_FullMethodName:
		return 95 * time.Second
	case v1.Control_GetDiagnostics_FullMethodName, v1.Control_GetReportPage_FullMethodName:
		return 10 * time.Second
	case v1.Control_RecoveryKit_FullMethodName, v1.Control_BuildGitHub_FullMethodName, v1.Control_CheckFollows_FullMethodName:
		return 240 * time.Second
	case v1.Control_BuildProject_FullMethodName, v1.Control_BuildAgent_FullMethodName, v1.Control_TestBuild_FullMethodName:
		return 175 * time.Second
	case v1.Control_OpenOwner_FullMethodName, v1.Control_ApproveAgentRelease_FullMethodName, v1.Control_ApproveAgentActivation_FullMethodName:
		return 125 * time.Second
	}
	return fallback
}

// callOutcome is one word for how a call ended. A call whose time ran out
// says so, whatever the handler made of it.
func callOutcome(ctx context.Context, err error) string {
	if err == nil {
		return "ok"
	}
	if ctx.Err() != nil {
		err = status.FromContextError(ctx.Err()).Err()
	}
	return status.Code(err).String()
}

func (c *control) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (_ any, err error) {
	if q, ok := req.(*v1.PrivateStorageRequest); ok {
		defer clearStorageKeys(q)
	}
	ctx, cancel := context.WithTimeout(ctx, unaryTimeout(info.FullMethod, 5*time.Second))
	defer cancel()
	if info.FullMethod != v1.Control_Challenge_FullMethodName {
		msg, ok := req.(rpc.ControlRequest)
		if !ok {
			return nil, denied
		}
		step := "control." + info.FullMethod[strings.LastIndexByte(info.FullMethod, '/')+1:]
		ctx = observe.Into(ctx, c.cfg.Observe)
		caller, refused := c.auth.authorize(ctx, info.FullMethod, msg)
		if refused != nil {
			// Nobody vouches for this request ID. It is left out.
			_, span := observe.Begin(ctx, step)
			span.End(callOutcome(ctx, refused))
			return nil, refused
		}
		// Every step taken for this request, here and in the programs it
		// reaches, is found again under its ID.
		id := msg.GetHeader().GetRequestId()
		var span *observe.Span
		ctx, span = observe.Root(ctx, step, id, observe.TraceOf(id), observe.SpanID{})
		span.Word("role", caller.role)
		// The proof admits one request within its original 15s window.
		// VM work and an independent human decision have separate bounded
		// completion deadlines. They cannot reuse the consumed proof.
		if unaryTimeout(info.FullMethod, 0) <= challengeTTL {
			var release context.CancelFunc
			ctx, release = context.WithDeadline(ctx, caller.deadline)
			defer release()
		}
		ctx = context.WithValue(ctx, callerKey{}, caller.caller)
		ctx = context.WithValue(ctx, roleKey{}, caller.role)
		// Registered last, so it runs first: the call's time is judged
		// before its context is let go.
		timed := ctx
		defer func() { span.End(callOutcome(timed, err)) }()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.halt:
		return nil, status.Error(codes.Unavailable, "node is stopping")
	default:
	}
	if c.cfg.State != nil && (info.FullMethod == v1.Control_BuildAgent_FullMethodName || info.FullMethod == v1.Control_BuildProject_FullMethodName || info.FullMethod == v1.Control_BuildGitHub_FullMethodName) {
		return c.runBuild(ctx, info.FullMethod, req.(rpc.ControlRequest), handler)
	}
	return handler(ctx, req)
}
func (c *control) Challenge(ctx context.Context, req *v1.ChallengeRequest) (*v1.ChallengeResponse, error) {
	return c.auth.challenge(ctx, req)
}
func (c *control) notifyLocked() {
	c.cursor++
	close(c.changed)
	c.changed = make(chan struct{})
}
func (c *control) snapshot() (*v1.Status, <-chan struct{}) {
	activity, changed := c.activitySnapshot()
	return activity.Status, changed
}

// Both protocols use one cursor and one scheduler sample. A change in the
// mix of lease slots and working jobs is observable even at a constant total.
func (c *control) activitySnapshot() (*v1.Activity, <-chan struct{}) {
	// Serialize observation through publication. Otherwise a stalled reader
	// could publish an older scheduler sample at a newer cursor. Never take
	// sampleMu while holding mu, or hold either lock during a stream send.
	c.sampleMu.Lock()
	defer c.sampleMu.Unlock()
	var peers uint32
	var capacity scheduler.Stats
	if c.cfg.Peers != nil {
		peers = c.cfg.Peers()
	}
	if c.cfg.Capacity != nil {
		capacity = c.cfg.Capacity.Stats()
	}
	c.mu.Lock()
	if c.draining && c.cfg.Capacity != nil && !capacity.Draining {
		// Drain sealed local admission after we sampled it. Refresh once,
		// without nesting the scheduler and control locks, so lifecycle
		// stop cannot use a pre-drain idle count. Drain is permanent.
		c.mu.Unlock()
		capacity = c.cfg.Capacity.Stats()
		c.mu.Lock()
	}
	defer c.mu.Unlock()
	if peers != c.peers || capacity.ActiveJobs != c.localJobs || capacity.ReservedSlots != c.reservedSlots {
		c.peers = peers
		c.localJobs = capacity.ActiveJobs
		c.reservedSlots = capacity.ReservedSlots
		c.notifyLocked()
	}
	state := v1.Status_STATE_READY
	if c.draining {
		state = v1.Status_STATE_DRAINING
	}
	s := &v1.Status{Major: rpc.Major, Profile: c.auth.profile, Generation: c.auth.generation,
		Cursor: c.cursor, State: state, ConnectedPeers: c.peers, ActiveJobs: c.localJobs + c.publicReads + c.workflowJobs + c.buildJobs}
	return &v1.Activity{Status: s, ReservedSlots: c.reservedSlots}, c.changed
}
func (c *control) GetStatus(ctx context.Context, _ *v1.StatusRequest) (*v1.Status, error) {
	snap, _ := c.snapshot()
	snap.Capabilities = capabilities(ctx.Value(roleKey{}).(string))
	return snap, nil
}

func (c *control) GetProviderStatus(ctx context.Context, _ *v1.StatusRequest) (*v1.ProviderStatus, error) {
	if c.cfg.Capacity == nil {
		return nil, unavailable
	}
	limits, held := c.cfg.Capacity.Budget()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &v1.ProviderStatus{
		Profile: c.auth.profile, Generation: c.auth.generation, Reason: held.Reason,
		MaxJobs: limits.MaxJobs, MemoryBytes: limits.MemoryBytes, StorageBytes: limits.StorageBytes,
		TrafficBytesPerSecond: limits.TrafficBytesPerSecond,
		HeldJobs:              held.ActiveJobs, HeldMemoryBytes: held.MemoryBytes, HeldStorageBytes: held.StorageBytes,
		HeldTrafficBytesPerSecond: held.TrafficBytesPerSecond,
	}, nil
}

func (c *control) GetActivity(ctx context.Context, _ *v1.StatusRequest) (*v1.Activity, error) {
	snap, _ := c.activitySnapshot()
	c.scopeActivity(snap, ctx.Value(roleKey{}).(string))
	return snap, nil
}
func (c *control) scopeActivity(a *v1.Activity, role string) {
	a.Status.Capabilities = capabilities(role)
	a.LocalPaper = a.Status.State == v1.Status_STATE_READY && c.cfg.DesktopPaper && c.cfg.Paper != nil && c.auth.mayQueryLocalPaper(role)
}
func (c *control) Watch(req *v1.WatchRequest, stream grpc.ServerStreamingServer[v1.Status]) error {
	return c.watch(stream.Context(), v1.Control_Watch_FullMethodName, req, func(a *v1.Activity) error {
		return stream.Send(a.Status)
	})
}
func (c *control) WatchActivity(req *v1.WatchRequest, stream grpc.ServerStreamingServer[v1.Activity]) error {
	return c.watch(stream.Context(), v1.Control_WatchActivity_FullMethodName, req, stream.Send)
}
func (c *control) watch(ctx context.Context, method string, req *v1.WatchRequest, send func(*v1.Activity) error) error {
	g, err := c.auth.authorize(ctx, method, req)
	if err != nil {
		return err
	}
	if req.Generation == 0 && req.AfterCursor != 0 {
		return status.Error(codes.InvalidArgument, "missing cursor generation")
	}
	select {
	case c.watches <- struct{}{}:
		defer func() { <-c.watches }()
	default:
		return status.Error(codes.ResourceExhausted, "watch limit")
	}
	timeout := time.NewTimer(g.deadline.Sub(c.auth.now()))
	defer timeout.Stop()
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	generation, cursor := req.Generation, req.AfterCursor
	for {
		activity, changed := c.activitySnapshot()
		s := activity.Status
		c.scopeActivity(activity, g.role)
		if !g.valid(c.auth.now()) {
			return denied
		}
		// Every event is a complete snapshot. A different generation or any
		// cursor gap (including a future cursor) forces a full refresh.
		if s.Generation != generation || s.Cursor != cursor {
			if err := send(activity); err != nil {
				return err
			}
			generation, cursor = s.Generation, s.Cursor
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.halt:
			return nil
		case <-timeout.C:
			return denied
		case <-changed:
		case <-poll.C:
		}
	}
}
func (c *control) drain(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case c.commits <- struct{}{}:
	}
	defer func() { <-c.commits }()
	c.cancelReservation("", "")
	if c.cfg.Capacity != nil {
		c.cfg.Capacity.Drain()
	}
	if c.cfg.DrainProvider != nil {
		c.cfg.DrainProvider()
	}
	c.mu.Lock()
	if !c.draining {
		c.draining = true
		c.notifyLocked()
	}
	c.mu.Unlock()
	return nil
}
func (c *control) Drain(ctx context.Context, req *v1.DrainRequest) (*v1.Acknowledgement, error) {
	if err := c.drain(ctx); err != nil {
		return nil, err
	}
	return &v1.Acknowledgement{RequestId: req.Header.RequestId}, nil
}
func (c *control) Stop(ctx context.Context, req *v1.StopRequest) (*v1.Acknowledgement, error) {
	// A lifecycle grant can stop only an already drained and idle node.
	// Admission has been sealed by Drain before the draining bit is set.
	if ctx.Value(roleKey{}) == "lifecycle" {
		s, _ := c.snapshot()
		c.mu.Lock()
		reserving := c.reservation != nil
		c.mu.Unlock()
		if s.State != v1.Status_STATE_DRAINING || s.ActiveJobs != 0 || reserving {
			return nil, unavailable
		}
	}
	if err := c.drain(ctx); err != nil {
		return nil, err
	}
	c.signalStop()
	return &v1.Acknowledgement{RequestId: req.Header.RequestId}, nil
}
