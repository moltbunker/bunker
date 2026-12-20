package api

import (
	"context"
	"errors"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	ErrAgentMissing = errors.New("no such agent")
	ErrAgentInvalid = errors.New("agent request refused")
	ErrAgentState   = errors.New("agent is not in a state that allows this")
	ErrAgentBusy    = errors.New("agent is busy")
	// The program or its memory needs more than a clone on this computer gets.
	ErrAgentTooLarge = errors.New("agent needs more than this computer lends to a clone")
	// The computer takes no new agent now. The ones it runs are not affected.
	ErrAgentFull = errors.New("this computer has no room for another agent")
	// The clones run on this computer, so nobody else can be given the key.
	ErrAgentLocal = errors.New("agent runs on this computer")
	// A node that hosts the agent is not on the signed list of hosting nodes.
	ErrAgentTrust = errors.New("a node that hosts this agent is not on the signed list")
	// An agent on nodes needs four of them: one for each clone and one for
	// the spares.
	ErrAgentNodes = errors.New("fewer than four hosting nodes took this agent")
	// Nothing was changed. Nodes that had already stopped are asked to run
	// again.
	ErrAgentNode = errors.New("a node that hosts this agent did not answer")
)

// AgentHost runs the agents of this daemon. It never holds an owner key: a
// release and an activation arrive already signed. Every method is safe for
// concurrent use and returns values that the caller owns.
type AgentHost interface {
	// Snapshot returns all agents, newest first. The channel closes on the
	// next change.
	Snapshot() (agents []*v1.Agent, cursor uint64, changed <-chan struct{})
	Prepare(ctx context.Context, req *v1.PrepareAgentRequest) (agent *v1.Agent, payload []byte, err error)
	Enroll(ctx context.Context, agent, release [32]byte, approval []byte) (*v1.Agent, error)
	Prove(ctx context.Context, agent, release [32]byte) (activation [32]byte, evidence []byte, err error)
	Activate(ctx context.Context, agent, release [32]byte, approval []byte) (*v1.Agent, error)
	Change(ctx context.Context, agent, release [32]byte, change v1.ChangeAgentRequest_Change, slot int) (*v1.Agent, error)
	// Follow sets what an agent follows, or with an update records a newer
	// version that was looked at. It changes nothing that runs.
	Follow(ctx context.Context, agent, release [32]byte, follow, update string, built bool) (*v1.Agent, error)
	Query(ctx context.Context, agent, release [32]byte, route string, input []byte) (*v1.AgentAnswer, error)
	// PlanData says what the owner would sign to let the agent open its own
	// data on the nodes that host it, or to take that back. It changes
	// nothing. Data takes the signer's answer.
	PlanData(ctx context.Context, agent, release [32]byte, open bool) (*v1.AgentDataPlan, error)
	Data(ctx context.Context, agent, release [32]byte, approval []byte) (*v1.Agent, error)
}

// agentAccess reports whether this is an agent operation, and whether the role
// may call it with this message. Reading is open to the paired desktop. Every
// other operation needs the CLI or the desktop's separate lifecycle key, which
// exists only when the daemon was started with it.
func agentAccess(method, role string, req rpc.ControlRequest) (agent, allowed bool) {
	if _, storage := req.(*v1.PrivateStorageRequest); storage || method == v1.Control_PrivateStorage_FullMethodName {
		return true, storage && method == v1.Control_PrivateStorage_FullMethodName && role == "cli"
	}
	if q, payment := req.(*v1.LocalPaymentRequest); payment || method == v1.Control_LocalPayment_FullMethodName {
		return true, payment && method == v1.Control_LocalPayment_FullMethodName && localPaymentAccess(role, q.GetAction())
	}
	var matches bool
	switch method {
	case v1.Control_GetWallet_FullMethodName:
		_, matches = req.(*v1.WalletQuery)
		return true, matches && (role == "cli" || role == "desktop")
	case v1.Control_QuotePayment_FullMethodName:
		_, matches = req.(*v1.WalletQuoteRequest)
		return true, matches && role == "cli"
	case v1.Control_RequestPayment_FullMethodName, v1.Control_CancelPayment_FullMethodName,
		v1.Control_SubmitSimulatedPayment_FullMethodName, v1.Control_SettleSimulatedPayment_FullMethodName,
		v1.Control_ReorganizeSimulatedPayment_FullMethodName, v1.Control_ReconcileSimulatedPayment_FullMethodName:
		action, ok := req.(*v1.WalletAction)
		return true, ok && role == "cli" && (len(action.GetPayerSignature()) == 0 || method == v1.Control_SubmitSimulatedPayment_FullMethodName)
	case v1.Control_RefundSimulatedPayment_FullMethodName:
		_, matches = req.(*v1.WalletRefundRequest)
		return true, matches && role == "cli"
	case v1.Control_BuildProject_FullMethodName:
		_, matches = req.(*v1.BuildProjectRequest)
	case v1.Control_BuildGitHub_FullMethodName:
		_, matches = req.(*v1.BuildGitHubRequest)
		return true, matches && role == "cli"
	case v1.Control_CheckFollows_FullMethodName:
		_, matches = req.(*v1.CheckFollowsRequest)
		return true, matches && role == "cli"
	case v1.Control_GetDeploymentTerms_FullMethodName:
		q, ok := req.(*v1.DeploymentTermsRequest)
		matches = ok && (!q.GetIncludePayload() || role == "cli")
	case v1.Control_GetBuildStatus_FullMethodName:
		_, matches = req.(*v1.BuildStatusRequest)
	case v1.Control_ServePublicReader_FullMethodName:
		_, matches = req.(*v1.PublicReaderRequest)
		return true, matches && role == "cli"
	case v1.Control_RunHarness_FullMethodName:
		_, matches = req.(*v1.HarnessRequest)
		return true, matches && harnessRole(role)
	case v1.Control_ValidateManifest_FullMethodName:
		_, matches = req.(*v1.ValidateManifestRequest)
		return true, matches && role == "cli"
	case v1.Control_VerifyPlan_FullMethodName:
		_, matches = req.(*v1.VerifyPlanRequest)
		return true, matches && role == "cli"
	case v1.Control_VerifyRelease_FullMethodName:
		_, matches = req.(*v1.VerifyReleaseRequest)
		return true, matches && role == "cli"
	case v1.Control_VerifyActivation_FullMethodName:
		_, matches = req.(*v1.VerifyActivationRequest)
		return true, matches && role == "cli"
	case v1.Control_ReviewPaperBuild_FullMethodName:
		_, matches = req.(*v1.ReviewPaperBuildRequest)
		return true, matches && role == "cli"
	case v1.Control_ProposePaperBuild_FullMethodName:
		_, matches = req.(*v1.ProposePaperBuildRequest)
		return true, matches && role == "cli"
	case v1.Control_VerifyPaperBuild_FullMethodName:
		_, matches = req.(*v1.VerifyPaperBuildRequest)
		return true, matches && role == "cli"
	case v1.Control_MeasureBuilder_FullMethodName:
		_, matches = req.(*v1.MeasureBuilderRequest)
		return true, matches && role == "cli"
	case v1.Control_ApplyPaperBuild_FullMethodName:
		_, matches = req.(*v1.ApplyPaperBuildRequest)
		return true, matches && role == "cli"
	case v1.Control_PrepareWasmRelease_FullMethodName:
		_, matches = req.(*v1.PrepareWasmReleaseRequest)
		return true, matches && role == "cli"
	case v1.Control_ReadWasm_FullMethodName:
		_, matches = req.(*v1.WasmReaderRequest)
		return true, matches && role == "cli"
	case v1.Control_RecoveryKit_FullMethodName:
		_, matches = req.(*v1.RecoveryKitRequest)
		return true, matches && role == "cli"
	case v1.Control_GetDiagnostics_FullMethodName:
		_, matches = req.(*v1.DiagnosticsRequest)
		return true, matches && role == "cli"
	case v1.Control_GetReportPage_FullMethodName:
		_, matches = req.(*v1.ReportRequest)
		return true, matches && role == "cli"
	case v1.Control_CreateProject_FullMethodName:
		_, matches = req.(*v1.CreateProjectRequest)
		return true, matches && role == "cli"
	case v1.Control_OpenOwner_FullMethodName:
		_, matches = req.(*v1.OpenOwnerRequest)
	case v1.Control_ApproveAgentRelease_FullMethodName, v1.Control_ApproveAgentActivation_FullMethodName:
		_, matches = req.(*v1.OwnerAgentRequest)
	case v1.Control_BuildAgent_FullMethodName:
		_, matches = req.(*v1.BuildAgentRequest)
	case v1.Control_TestBuild_FullMethodName:
		_, matches = req.(*v1.TestBuildRequest)
	case v1.Control_InspectBuild_FullMethodName:
		_, matches = req.(*v1.InspectBuildRequest)
	case v1.Control_ListAgents_FullMethodName:
		_, matches = req.(*v1.StatusRequest)
		return true, matches && (role == "cli" || role == "desktop")
	case v1.Control_WatchAgents_FullMethodName:
		_, matches = req.(*v1.WatchRequest)
		return true, matches && (role == "cli" || role == "desktop")
	case v1.Control_PrepareAgent_FullMethodName:
		_, matches = req.(*v1.PrepareAgentRequest)
	case v1.Control_EnrollAgent_FullMethodName, v1.Control_ActivateAgent_FullMethodName:
		_, matches = req.(*v1.SignedAgentRequest)
	case v1.Control_ProveAgent_FullMethodName:
		_, matches = req.(*v1.AgentRequest)
	case v1.Control_ChangeAgent_FullMethodName:
		q, ok := req.(*v1.ChangeAgentRequest)
		if ok && q.Change == v1.ChangeAgentRequest_CHANGE_VERSION {
			return true, false
		}
		if ok && q.Change == v1.ChangeAgentRequest_CHANGE_FOLLOW {
			return true, role == "cli"
		}
		matches = ok
	case v1.Control_QueryAgent_FullMethodName:
		_, matches = req.(*v1.QueryAgentRequest)
	case v1.Control_PlanAgentData_FullMethodName:
		_, matches = req.(*v1.AgentDataRequest)
	default:
		return false, false
	}
	return true, matches && (role == "cli" || role == "lifecycle")
}

func agentError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return status.FromContextError(ctx.Err()).Err()
	}
	switch {
	case errors.Is(err, ErrAgentMissing):
		return status.Error(codes.NotFound, ErrAgentMissing.Error())
	case errors.Is(err, ErrAgentTooLarge):
		return status.Error(codes.OutOfRange, ErrAgentTooLarge.Error())
	case errors.Is(err, ErrAgentInvalid):
		return status.Error(codes.InvalidArgument, ErrAgentInvalid.Error())
	case errors.Is(err, ErrAgentState):
		return status.Error(codes.FailedPrecondition, ErrAgentState.Error())
	case errors.Is(err, ErrAgentLocal):
		return status.Error(codes.FailedPrecondition, ErrAgentLocal.Error())
	case errors.Is(err, ErrAgentTrust):
		return status.Error(codes.FailedPrecondition, ErrAgentTrust.Error())
	case errors.Is(err, ErrAgentFull):
		return status.Error(codes.ResourceExhausted, ErrAgentFull.Error())
	case errors.Is(err, ErrAgentNodes):
		return status.Error(codes.ResourceExhausted, ErrAgentNodes.Error())
	case errors.Is(err, ErrAgentNode):
		return status.Error(codes.ResourceExhausted, ErrAgentNode.Error())
	case errors.Is(err, ErrAgentBusy):
		return status.Error(codes.ResourceExhausted, ErrAgentBusy.Error())
	}
	return unavailable
}

// agents returns the host for an operation. A draining node still lets its
// owner stop, remove and ask agents, but takes on nothing new.
func (c *control) agents(adds bool) (AgentHost, error) {
	if c.cfg.Agents == nil {
		return nil, status.Error(codes.Unimplemented, "this node does not run agents")
	}
	c.mu.Lock()
	draining := c.draining
	c.mu.Unlock()
	if adds && draining {
		return nil, unavailable
	}
	return c.cfg.Agents, nil
}

// AgentHistory is an agent host that also keeps what it saw happen.
type AgentHistory interface {
	// History returns the newest events, oldest first, for the caller to keep.
	History() []*v1.AgentEvent
}

func (c *control) agentList(host AgentHost) (*v1.AgentList, <-chan struct{}, error) {
	agents, cursor, changed := host.Snapshot()
	list := &v1.AgentList{Profile: c.auth.profile, Generation: c.auth.generation, Cursor: cursor, Agents: agents}
	if h, ok := host.(AgentHistory); ok {
		list.Events = h.History()
	}
	if rpc.CheckAgentReply(list) != nil {
		return nil, nil, unavailable
	}
	return list, changed, nil
}

func (c *control) ListAgents(ctx context.Context, _ *v1.StatusRequest) (*v1.AgentList, error) {
	host, err := c.agents(false)
	if err != nil {
		return nil, err
	}
	list, _, err := c.agentList(host)
	if err != nil {
		return nil, err
	}
	return list, ctx.Err()
}

func (c *control) WatchAgents(req *v1.WatchRequest, stream grpc.ServerStreamingServer[v1.AgentList]) error {
	ctx := stream.Context()
	g, err := c.auth.authorize(ctx, v1.Control_WatchAgents_FullMethodName, req)
	if err != nil {
		return err
	}
	if req.Generation == 0 && req.AfterCursor != 0 {
		return status.Error(codes.InvalidArgument, "missing cursor generation")
	}
	host, err := c.agents(false)
	if err != nil {
		return err
	}
	select {
	case c.watches <- struct{}{}:
		defer func() { <-c.watches }()
	default:
		return status.Error(codes.ResourceExhausted, "watch limit")
	}
	timeout := time.NewTimer(g.deadline.Sub(c.auth.now()))
	defer timeout.Stop()
	// Expiry is a change that no event announces.
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	generation, cursor := req.Generation, req.AfterCursor
	for {
		list, changed, err := c.agentList(host)
		if err != nil {
			return err
		}
		if !g.valid(c.auth.now()) {
			return denied
		}
		if list.Generation != generation || list.Cursor != cursor {
			if err := stream.Send(list); err != nil {
				return err
			}
			generation, cursor = list.Generation, list.Cursor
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

func (c *control) PrepareAgent(ctx context.Context, req *v1.PrepareAgentRequest) (*v1.PreparedAgent, error) {
	host, err := c.agents(true)
	if err != nil {
		return nil, err
	}
	agent, payload, err := host.Prepare(ctx, req)
	if err != nil {
		return nil, agentError(ctx, err)
	}
	return &v1.PreparedAgent{RequestId: req.Header.RequestId, Agent: agent, ReleasePayload: payload}, nil
}

func (c *control) EnrollAgent(ctx context.Context, req *v1.SignedAgentRequest) (*v1.AgentReply, error) {
	host, err := c.agents(true)
	if err != nil {
		return nil, err
	}
	agent, err := host.Enroll(ctx, [32]byte(req.Agent), [32]byte(req.Release), req.Approval)
	return agentReply(ctx, req.Header, agent, err)
}

func (c *control) ProveAgent(ctx context.Context, req *v1.AgentRequest) (*v1.AgentProof, error) {
	host, err := c.agents(true)
	if err != nil {
		return nil, err
	}
	activation, evidence, err := host.Prove(ctx, [32]byte(req.Agent), [32]byte(req.Release))
	if err != nil {
		return nil, agentError(ctx, err)
	}
	return &v1.AgentProof{RequestId: req.Header.RequestId, Agent: req.Agent, Release: req.Release, Activation: activation[:], Evidence: evidence}, nil
}

func (c *control) ActivateAgent(ctx context.Context, req *v1.SignedAgentRequest) (*v1.AgentReply, error) {
	host, err := c.agents(true)
	if err != nil {
		return nil, err
	}
	agent, err := host.Activate(ctx, [32]byte(req.Agent), [32]byte(req.Release), req.Approval)
	return agentReply(ctx, req.Header, agent, err)
}

func (c *control) ChangeAgent(ctx context.Context, req *v1.ChangeAgentRequest) (*v1.AgentReply, error) {
	host, err := c.agents(req.Change == v1.ChangeAgentRequest_CHANGE_START || req.Change == v1.ChangeAgentRequest_CHANGE_RESTART)
	if err != nil {
		return nil, err
	}
	var agent *v1.Agent
	switch req.Change {
	case v1.ChangeAgentRequest_CHANGE_VERSION:
		// An update is recorded by the daemon only after checking its source.
		return nil, denied
	case v1.ChangeAgentRequest_CHANGE_FOLLOW:
		if ctx.Value(roleKey{}) != "cli" || req.Update != "" || req.Built {
			return nil, denied
		}
		agent, err = host.Follow(ctx, [32]byte(req.Agent), [32]byte(req.Release), req.Follow, "", false)
	case v1.ChangeAgentRequest_CHANGE_DATA:
		agent, err = host.Data(ctx, [32]byte(req.Agent), [32]byte(req.Release), req.Approval)
	default:
		agent, err = host.Change(ctx, [32]byte(req.Agent), [32]byte(req.Release), req.Change, int(req.Slot))
	}
	return agentReply(ctx, req.Header, agent, err)
}

func (c *control) PlanAgentData(ctx context.Context, req *v1.AgentDataRequest) (*v1.AgentDataPlan, error) {
	host, err := c.agents(req.Open)
	if err != nil {
		return nil, err
	}
	plan, err := host.PlanData(ctx, [32]byte(req.Agent), [32]byte(req.Release), req.Open)
	if err != nil {
		return nil, agentError(ctx, err)
	}
	plan.RequestId = req.Header.RequestId
	return plan, nil
}

func agentReply(ctx context.Context, h *v1.Header, agent *v1.Agent, err error) (*v1.AgentReply, error) {
	if err != nil {
		return nil, agentError(ctx, err)
	}
	return &v1.AgentReply{RequestId: h.RequestId, Agent: agent}, nil
}

func (c *control) QueryAgent(ctx context.Context, req *v1.QueryAgentRequest) (*v1.AgentAnswer, error) {
	host, err := c.agents(false)
	if err != nil {
		return nil, err
	}
	answer, err := host.Query(ctx, [32]byte(req.Agent), [32]byte(req.Release), req.Route, req.Input)
	if err != nil {
		return nil, agentError(ctx, err)
	}
	answer.RequestId, answer.Agent, answer.Release = req.Header.RequestId, req.Agent, req.Release
	return answer, nil
}

// checkAgentCall binds a reply to its request, and a list to this daemon boot.
func (c *Client) checkAgentCall(generation uint64, req rpc.ControlRequest, reply any) error {
	return checkAgentCall(c.ep.profile, generation, req, reply)
}

func checkAgentCall(profile string, generation uint64, req rpc.ControlRequest, reply any) error {
	ok := false
	switch r := reply.(type) {
	case *v1.AgentList:
		ok = rpc.CheckAgentReply(r) == nil && generation != 0 && r.Generation == generation && r.Profile == profile
	case *v1.PreparedAgent:
		q, _ := req.(*v1.PrepareAgentRequest)
		ok = rpc.CheckPreparedAgent(q, r) == nil
	case *v1.AgentReply:
		q, _ := req.(rpc.AgentTarget)
		ok = rpc.CheckAgentReply(r) == nil && rpc.CheckAgentTarget(q, r.RequestId, r.Agent.Id, r.Agent.Release) == nil
	case *v1.AgentProof:
		q, _ := req.(rpc.AgentTarget)
		ok = rpc.CheckAgentReply(r) == nil && rpc.CheckAgentTarget(q, r.RequestId, r.Agent, r.Release) == nil
	case *v1.AgentAnswer:
		q, _ := req.(rpc.AgentTarget)
		ok = rpc.CheckAgentReply(r) == nil && rpc.CheckAgentTarget(q, r.RequestId, r.Agent, r.Release) == nil
	case *v1.AgentDataPlan:
		q, _ := req.(*v1.AgentDataRequest)
		ok = rpc.CheckAgentReply(r) == nil && q != nil && r.RequestId == q.Header.GetRequestId() && (q.Open || r.Holders == "-")
	}
	if !ok {
		return denied
	}
	return nil
}
