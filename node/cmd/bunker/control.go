package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	errArguments = errors.New("invalid control arguments")
	errInput     = errors.New("invalid manifest or signed approval")
	errReply     = errors.New("invalid daemon response")
	errOutput    = errors.New("cannot write control output")
	requestID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	deploymentID = regexp.MustCompile(`^dep-[0-9a-f]{32}$`)
	hexID        = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type controlOptions struct {
	dir                  string
	timeout              time.Duration
	id, digest, approval string
	generation, cursor   string
	activation           string
	public               bool
	once                 bool
	activity             bool
	standby              bool
	placement            placementOptions
}

func addControl(root *cobra.Command) {
	for _, spec := range []struct {
		use, description string
		count            int
	}{
		{"status", "Show the local node snapshot", 0},
		{"provider-status", "Show the current scheduler limits, reservations and admission reason", 0},
		{"node-review", "Inspect local release decisions, workflow grants and runtime alerts", 0},
		{"availability", "Inspect this boot's local reader or standby observations", 0},
		{"plan MANIFEST", "Preview a YAML plan on the local node", 1},
		{"approve MANIFEST APPROVAL", "Register a signed approval for this exact YAML plan", 2},
		{"deploy", "Record a pending deployment intent", 0},
		{"lock-placement MANIFEST PLAN_APPROVAL RELEASE_APPROVAL", "Lock three paper-index slots with an optional standby", 3},
		{"reserve-placement", "Reserve the locked paper-index slots for public staging", 0},
		{"prepare-launch", "Collect signed readiness and retention evidence after reserve-placement on this boot", 0},
		{"commit-launch APPROVAL", "Commit a reviewed paper-index launch with a signed owner approval", 1},
		{"inspect DEPLOYMENT_ID", "Inspect a deployment intent", 1},
		{"watch", "Stream node snapshots as JSON lines until the deadline", 0},
		{"cancel DEPLOYMENT_ID", "Cancel a pending deployment intent", 1},
		{"workflow ACTION", "Manage an authorized local workflow", 1},
		{"invoke ROUTE INPUT", "Query the pinned local paper index using search or document", 2},
		{"query-public URI ROUTE INPUT", "Send a public search or document query to a pinned paper index", 3},
		{"cancel-invocation INVOCATION_ID", "Interrupt an active paper query or workflow call in one daemon generation", 1},
		{"drain", "Request a node drain", 0},
		{"stop", "Request a graceful node shutdown", 0},
	} {
		options := new(controlOptions)
		cmd := &cobra.Command{
			Use: spec.use, Short: spec.description,
			Args: func(_ *cobra.Command, args []string) error {
				if len(args) != spec.count {
					return errArguments
				}
				return nil
			},
			RunE: options.run,
		}
		// Cobra's default flag errors can quote arbitrary command-line input.
		cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errArguments })
		flags := cmd.Flags()
		const profileHelp = "Absolute path to the private profile directory (required)"
		defaultTimeout := 5 * time.Second
		launch := cmd.Name() == "prepare-launch" || cmd.Name() == "commit-launch"
		if launch || cmd.Name() == "query-public" || cmd.Name() == "reserve-placement" {
			// Multi-peer work shares the existing short-lived control grant.
			defaultTimeout = 15 * time.Second
		}
		if launch || cmd.Name() == "query-public" || cmd.Name() == "lock-placement" || cmd.Name() == "reserve-placement" ||
			cmd.Name() == "availability" || cmd.Name() == "workflow" || cmd.Name() == "provider-status" || cmd.Name() == "node-review" {
			bindUniqueString(cmd, "profile", profileHelp, &options.dir)
		} else {
			flags.StringVar(&options.dir, "profile", "", profileHelp)
		}
		switch cmd.Name() {
		case "workflow":
			options.bindWorkflow(cmd)
		case "availability":
			options.bindAvailability(cmd, defaultTimeout)
		case "lock-placement":
			options.placement.bind(cmd, &options.timeout, defaultTimeout)
		case "reserve-placement", "prepare-launch", "commit-launch":
			timeoutHelp := "Total command deadline, up to 15s"
			switch cmd.Name() {
			case "reserve-placement":
				timeoutHelp = "Total command deadline, up to 1m. Earlier session expiry applies"
				cmd.Long = cmd.Short + ". Allow the configured requester to stage the approved public release, " +
					"contact both initial remote providers and transfer the public component. " +
					"Use --standby only for a placement locked with --handover-ms. This also reserves the fourth provider. Receipt hashes " +
					"record reservations only. Readiness, retention and activation need separate evidence. " +
					"After interruption, retry with the same deployment, selection and standby choice. " +
					"An expired offer can only recover an existing receipt. Cancelling this intent drains its dedicated requester."
			case "prepare-launch":
				cmd.Long = cmd.Short + ". Probe the selected providers and return a public review packet. " +
					"Use --standby for a locked handover. The standby supplies a reservation only. " +
					"Check the packet independently before signing. A recovery-only packet can only help recover an existing launch. " +
					"Preparation grants no permission to serve."
			case "commit-launch":
				cmd.Long = cmd.Short + ". Supply the reviewed activation digest and the matching lowercase hex COSE approval. " +
					"Use --standby for a locked handover. " +
					"Use - to read the approval from stdin. Never supply an owner key. After interruption, retry only the same approved launch."
				bindUniqueString(cmd, "activation", "Reviewed activation SHA-256 in lowercase `hex`", &options.activation)
			}
			flags.BoolFunc("standby", "Use the four-provider placement locked with --handover-ms", func(value string) error {
				if value != "true" || options.placement.standby {
					return errArguments
				}
				options.placement.standby = true
				return nil
			})
			options.timeout = defaultTimeout
			flags.Var(&placementDeadline{Duration: &options.timeout}, "timeout", timeoutHelp)
			bindUniqueString(cmd, "deployment", "Pending deployment ID from lock-placement", &options.placement.deployment)
			bindUniqueString(cmd, "selection", "Locked selection SHA-256 in lowercase `hex`", &options.digest)
		default:
			flags.DurationVar(&options.timeout, "timeout", defaultTimeout, "Total command deadline, up to 1m")
		}
		if cmd.Name() == "status" || cmd.Name() == "watch" {
			flags.BoolVar(&options.activity, "activity", false, "Report running jobs and reserved slots separately")
		}
		switch cmd.Name() {
		case "deploy":
			flags.StringVar(&options.id, "id", "", "Caller request ID to reuse for identical retries")
			flags.StringVar(&options.digest, "digest", "", "Plan SHA-256 in lowercase hex")
			flags.StringVar(&options.approval, "approval", "", "Approval ID in lowercase hex")
		case "watch":
			flags.StringVar(&options.generation, "generation", "0", "Previous node generation")
			flags.StringVar(&options.cursor, "after-cursor", "0", "Last observed cursor in that generation")
			flags.BoolVar(&options.once, "once", false, "Exit after the first snapshot")
		case "invoke":
			flags.StringVar(&options.id, "id", "", "Unique invocation ID for this daemon generation (required)")
			flags.StringVar(&options.generation, "generation", "", "Expected daemon generation (defaults to current status)")
		case "query-public":
			options.bindPublic(cmd)
		case "cancel-invocation":
			cmd.Long = cmd.Short + ". A dispatched action may already have reached its recipient. Check workflow status using the original operation ID."
			flags.StringVar(&options.generation, "generation", "", "Daemon generation of the active invocation (required)")
		}
		root.AddCommand(cmd)
	}
}

func (o *controlOptions) run(cmd *cobra.Command, args []string) error {
	dir := strings.TrimRight(o.dir, "/")
	if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) || strings.IndexByte(dir, 0) >= 0 ||
		o.timeout <= 0 || o.timeout > time.Minute {
		return errArguments
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), o.timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	var plan controlPlan
	var generation, cursor uint64
	var digest []byte
	var route pb.InvokeRequest_Route
	var destination publicDestination
	var selection *pb.LockPlacementRequest
	var commit *pb.CommitLaunchRequest
	var workflow *pb.WorkflowRequest
	switch cmd.Name() {
	case "workflow":
		var err error
		workflow, err = o.loadWorkflow(ctx, cmd, args[0])
		if err != nil {
			return err
		}
		defer clear(workflow.Packet)
	case "availability":
		var ok bool
		generation, ok = decimalCounter(o.generation)
		if !ok || generation == 0 {
			return errArguments
		}
	case "reserve-placement", "prepare-launch", "commit-launch":
		var pin [32]byte
		if !deploymentID.MatchString(o.placement.deployment) || !decodePin(o.digest, &pin) ||
			(cmd.Name() != "reserve-placement" && o.timeout > 15*time.Second) {
			return errArguments
		}
		digest = pin[:]
		if cmd.Name() == "commit-launch" {
			var err error
			commit, err = o.loadCommit(ctx, cmd, args[0], pin)
			if err != nil {
				return err
			}
			defer clear(commit.ActivationApproval)
		}
	case "lock-placement":
		var err error
		selection, err = o.placement.load(ctx, cmd, args)
		if err != nil {
			return err
		}
		defer clear(selection.PlanApproval)
		defer clear(selection.ReleaseApproval)
	case "plan", "approve":
		var err error
		plan, err = loadControlPlan(ctx, cmd, args)
		if err != nil {
			return err
		}
		defer clear(plan.authorization)
	case "deploy":
		if !requestID.MatchString(o.id) || !hexID.MatchString(o.digest) || !hexID.MatchString(o.approval) {
			return errArguments
		}
		digest, _ = hex.DecodeString(o.digest)
		if [sha256.Size]byte(digest) == ([sha256.Size]byte{}) {
			return errArguments
		}
	case "inspect", "cancel":
		if !deploymentID.MatchString(args[0]) {
			return errArguments
		}
	case "invoke", "query-public", "cancel-invocation":
		if cmd.Name() == "cancel-invocation" || cmd.Flags().Changed("generation") {
			var ok bool
			generation, ok = decimalCounter(o.generation)
			if !ok || generation == 0 {
				return errArguments
			}
		}
		if cmd.Name() == "cancel-invocation" {
			if !requestID.MatchString(args[0]) {
				return errArguments
			}
			break
		}
		if cmd.Name() == "query-public" {
			var err error
			destination, err = o.publicDestination(args[0])
			if err != nil {
				return err
			}
			args = args[1:] // Both query commands now have ROUTE INPUT.
		}
		if !requestID.MatchString(o.id) || !paper.ValidInput(args[0], []byte(args[1])) {
			return errArguments
		}
		switch args[0] {
		case "search":
			route = pb.InvokeRequest_ROUTE_SEARCH
		case "document":
			route = pb.InvokeRequest_ROUTE_DOCUMENT
		default:
			return errArguments
		}
	case "watch":
		var ok bool
		generation, ok = decimalCounter(o.generation)
		if !ok {
			return errArguments
		}
		cursor, ok = decimalCounter(o.cursor)
		if !ok || (cursor != 0 && generation == 0) {
			return errArguments
		}
	}

	client, err := api.Dial(ctx, dir, "cli")
	if err != nil {
		return controlError(err)
	}
	defer client.Close()
	header := client.Header(o.id)
	out := json.NewEncoder(cmd.OutOrStdout())
	var ack *pb.Acknowledgement
	switch cmd.Name() {
	case "workflow":
		workflow.Header = header
		return runWorkflow(ctx, client, workflow, out)
	case "status":
		return o.showStatus(ctx, client, &pb.StatusRequest{Header: header}, out)
	case "provider-status":
		return showProviderStatus(ctx, client, &pb.StatusRequest{Header: header}, out)
	case "node-review":
		return showNodeReview(ctx, client, &pb.StatusRequest{Header: header}, out)
	case "availability":
		return showAvailability(ctx, client, &pb.AvailabilityRequest{
			Header: header, Generation: generation, Standby: o.standby,
		}, out)
	case "watch":
		return o.watchStatus(ctx, client, &pb.WatchRequest{Header: header, Generation: generation, AfterCursor: cursor}, out)
	case "plan", "approve":
		return plan.submit(ctx, client, header, out)
	case "lock-placement":
		selection.Header = header
		return submitPlacement(ctx, client, client.Header(""), selection, out)
	case "reserve-placement":
		return submitReservation(ctx, client, client.Header(""), &pb.ReservePlacementRequest{
			Header: header, DeploymentId: o.placement.deployment, SelectionSha256: digest, Standby: o.placement.standby,
		}, out)
	case "prepare-launch":
		return submitPrepareLaunch(ctx, client, client.Header(""), &pb.PrepareLaunchRequest{
			Header: header, DeploymentId: o.placement.deployment, SelectionSha256: digest, Standby: o.placement.standby,
		}, out)
	case "commit-launch":
		commit.Header = header
		return submitCommitLaunch(ctx, client, client.Header(""), commit, out)
	case "deploy":
		deployed, err := client.Deploy(ctx, &pb.DeployRequest{Header: header, PlanSha256: digest, ApprovalId: o.approval})
		if err != nil {
			return controlError(err)
		}
		if !bytes.Equal(deployed.GetPlanSha256(), digest) || deployed.GetReleaseSha256() != nil {
			return errReply
		}
		return writeDeployment(out, deployed)
	case "inspect":
		deployed, err := client.Inspect(ctx, &pb.InspectRequest{Header: header, DeploymentId: args[0]})
		if err != nil {
			return controlError(err)
		}
		if deployed.GetDeploymentId() != args[0] {
			return errReply
		}
		return writeDeployment(out, deployed)
	case "cancel":
		ack, err = client.Cancel(ctx, &pb.CancelRequest{Header: header, OperationId: args[0]})
	case "invoke", "query-public":
		if generation == 0 {
			snapshot, err := client.GetStatus(ctx, &pb.StatusRequest{Header: client.Header("")})
			if err != nil {
				return controlError(err)
			}
			if snapshot.GetMajor() != rpc.Major || snapshot.Profile != header.Profile || snapshot.Generation == 0 {
				return errReply
			}
			generation = snapshot.Generation
		}
		if cmd.Name() == "query-public" {
			request := destination.request(header, generation, route, args[1])
			reply, err := client.QueryPublic(ctx, request)
			if err != nil {
				return controlError(err)
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return destination.write(out, header.RequestId, generation, args[0], reply)
		}
		reply, err := client.Invoke(ctx, &pb.InvokeRequest{
			Header: header, Generation: generation, Route: route, Payload: []byte(args[1]),
		})
		if err != nil {
			return controlError(err)
		}
		return writeInvocation(out, header.RequestId, generation, args[0], reply)
	case "cancel-invocation":
		ack, err = client.CancelInvocation(ctx, &pb.CancelInvocationRequest{
			Header: header, Generation: generation, InvocationId: args[0],
		})
	case "drain":
		ack, err = client.Drain(ctx, &pb.DrainRequest{Header: header})
	case "stop":
		ack, err = client.Stop(ctx, &pb.StopRequest{Header: header})
	default:
		return errArguments
	}
	if err != nil {
		return controlError(err)
	}
	if ack.GetRequestId() != header.RequestId {
		return errReply
	}
	return emit(out, struct {
		ID string `json:"request_id"`
	}{header.RequestId})
}

func writeInvocation(out *json.Encoder, id string, generation uint64, route string, reply *pb.InvokeResponse) error {
	if reply == nil || reply.RequestId != id || !requestID.MatchString(id) || generation == 0 ||
		reply.Generation != generation || rpc.CheckKnown(reply) != nil ||
		hex.EncodeToString(reply.ComponentSha256) != paper.ComponentSHA256 || !paper.ValidReply(route, reply.Reply) {
		return errReply
	}
	return emit(out, struct {
		ID         string `json:"request_id"`
		Generation uint64 `json:"generation,string"`
		Component  string `json:"component_sha256"`
		Reply      string `json:"reply"`
	}{id, generation, paper.ComponentSHA256, string(reply.Reply)})
}

func decimalCounter(input string) (uint64, bool) {
	n, err := strconv.ParseUint(input, 10, 64)
	return n, err == nil && strconv.FormatUint(n, 10) == input
}

// Wait for pipe input without blocking past the command context. The CLI
// owns stdin for the duration of a command and does not close the descriptor.
type controlStdin struct {
	ctx  context.Context
	file *os.File
}

func (r controlStdin) Read(p []byte) (int, error) {
	fds := []unix.PollFd{{Fd: int32(r.file.Fd()), Events: unix.POLLIN}}
	for {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
		n, err := unix.Poll(fds, 20)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n > 0 {
			return r.file.Read(p)
		}
	}
}

type controlPlan struct {
	yaml, authorization []byte
	preview             manifest.Preview
}

// The v1 control endpoint accepts a single signed COSE plan approval.
const maxApprovalBytes = 4096

func loadControlPlan(ctx context.Context, cmd *cobra.Command, args []string) (controlPlan, error) {
	var p controlPlan
	if len(args) == 2 && args[0] == "-" && args[1] == "-" {
		return p, errArguments
	}
	if file, ok := cmd.InOrStdin().(*os.File); ok {
		cmd.SetIn(controlStdin{ctx, file})
		defer cmd.SetIn(file)
	}
	source, err := readInput(cmd, args[0], manifest.MaxBytes)
	if ctx.Err() != nil {
		return p, ctx.Err()
	}
	if err != nil {
		return p, errInput
	}
	local, err := manifest.ParseYAML(source)
	if err != nil {
		return p, errInput
	}
	p.yaml = source
	p.preview, err = local.Preview()
	if err != nil {
		return p, errInput
	}
	if len(args) == 2 {
		text, err := readInput(cmd, args[1], 2*maxApprovalBytes+1)
		if ctx.Err() != nil {
			return p, ctx.Err()
		}
		if err != nil {
			return p, errInput
		}
		defer clear(text)
		p.authorization, err = identity.DecodeApproval(text)
		if err != nil {
			return p, errInput
		}
	}
	return p, nil
}

func (p controlPlan) checkResponse(response *pb.PlanResponse) error {
	// A daemon must agree on both the digest and its precise meaning before
	// receiving a signed authorization. Never forward a raw JSON response.
	if len(response.GetPlanSha256()) != sha256.Size || hex.EncodeToString(response.PlanSha256) != p.preview.Digest {
		return errReply
	}
	normalized, err := manifest.ParseForm(response.GetNormalizedJson())
	if err != nil {
		return errReply
	}
	remote, err := normalized.Preview()
	if err != nil || remote.Digest != p.preview.Digest {
		return errReply
	}
	return nil
}

func (p controlPlan) submit(ctx context.Context, client *api.Client, header *pb.Header, out *json.Encoder) error {
	response, err := client.Plan(ctx, &pb.PlanRequest{Header: header, ManifestYaml: p.yaml})
	if err != nil {
		return controlError(err)
	}
	if err := p.checkResponse(response); err != nil {
		return err
	}
	if p.authorization == nil {
		return emit(out, p.preview)
	}
	approval, err := client.Approve(ctx, &pb.ApprovalRequest{
		Header: client.Header(""), PlanSha256: response.PlanSha256, Authorization: p.authorization,
	})
	if err != nil {
		return controlError(err)
	}
	return p.writeApproval(out, approval)
}

func (p controlPlan) writeApproval(out *json.Encoder, approval *pb.Approval) error {
	id := sha256.Sum256(p.authorization)
	if approval.GetApprovalId() != hex.EncodeToString(id[:]) || len(approval.PlanSha256) != sha256.Size ||
		hex.EncodeToString(approval.PlanSha256) != p.preview.Digest || approval.ExpiresAtUnix == 0 {
		return errReply
	}
	return emit(out, struct {
		ID      string `json:"approval_id"`
		Digest  string `json:"plan_sha256"`
		Expires uint64 `json:"expires_at_unix,string"`
	}{approval.ApprovalId, p.preview.Digest, approval.ExpiresAtUnix})
}

func writeDeployment(out *json.Encoder, d *pb.Deployment) error {
	d, err := rpc.DeploymentSnapshot(d, time.Now())
	if err != nil {
		return errReply
	}
	var launch string
	if d.ApprovalSha256 != nil {
		launch = "committed"
	} else if d.ActivationSha256 != nil {
		launch = "prepared"
	}
	return emit(out, struct {
		ID                string `json:"deployment_id"`
		Digest            string `json:"plan_sha256"`
		Revision          uint64 `json:"revision,string"`
		Phase             string `json:"phase"`
		Ready             uint32 `json:"ready"`
		Retained          uint32 `json:"retained_remote"`
		Launch            string `json:"launch_state,omitempty"`
		Release           string `json:"release_sha256,omitempty"`
		Selection         string `json:"selection_sha256,omitempty"`
		Activation        string `json:"activation_sha256,omitempty"`
		Approval          string `json:"approval_sha256,omitempty"`
		ValidUntilMS      int64  `json:"valid_until_ms,string,omitempty"`
		HandoverMS        int64  `json:"handover_ms,string,omitempty"`
		ScheduleExpiresMS int64  `json:"schedule_expires_ms,string,omitempty"`
		ClockErrorMS      int64  `json:"clock_error_ms,string,omitempty"`
	}{
		ID: d.DeploymentId, Digest: hex.EncodeToString(d.PlanSha256), Revision: d.Revision, Phase: d.Phase,
		Ready: d.Ready, Retained: d.RetainedRemote, Launch: launch, Release: hex.EncodeToString(d.ReleaseSha256),
		Selection: hex.EncodeToString(d.SelectionSha256), Activation: hex.EncodeToString(d.ActivationSha256),
		Approval: hex.EncodeToString(d.ApprovalSha256), ValidUntilMS: d.ValidUntilMs,
		HandoverMS: d.HandoverMs, ScheduleExpiresMS: d.ScheduleExpiresMs, ClockErrorMS: d.ClockErrorMs,
	})
}

func emit(out *json.Encoder, value any) error {
	if err := out.Encode(value); err != nil {
		return errOutput
	}
	return nil
}

// gRPC descriptions and local filesystem errors may contain private values.
func controlError(err error) error {
	if errors.Is(err, api.ErrLocal) {
		return errors.New("cannot reach the Bunker node. Check that it is running and that --profile names its folder")
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	switch status.Code(err) {
	case codes.Canceled:
		return context.Canceled
	case codes.DeadlineExceeded:
		return context.DeadlineExceeded
	case codes.Unauthenticated, codes.PermissionDenied:
		return errors.New("control request denied")
	case codes.AlreadyExists, codes.Aborted:
		return errors.New("control request conflicts with existing state")
	case codes.NotFound:
		return errors.New("control resource not found")
	case codes.InvalidArgument:
		return errArguments
	case codes.FailedPrecondition:
		return errors.New("control precondition failed")
	case codes.ResourceExhausted:
		return errors.New("control resource limit reached")
	case codes.Unavailable:
		return errors.New("local daemon unavailable")
	default:
		return errors.New("local control request failed")
	}
}
