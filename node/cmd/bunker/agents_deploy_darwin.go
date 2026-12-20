//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/sitebuild"
	"bunker.local/node/internal/wasmapp"
	"github.com/spf13/cobra"
)

func init() {
	var p [32]byte
	if decodePin(macHarnessDaemon, &p) && decodePin(macHarnessOwner, &p) {
		platformAgentCommands = func(control func() agentControl, show func(*cobra.Command, []*pb.Agent) error) []*cobra.Command {
			return []*cobra.Command{deployAgentCommand(control, show)}
		}
		platformProduct, platformChecks = macProduct, macChecks
		deploySite = func(p *product) *cobra.Command {
			return macDeployBuild(p.control, func(cmd *cobra.Command, agents []*pb.Agent) error {
				if p.json {
					return p.emit(cmd, viewAgents(agents, time.Now())[0])
				}
				writeDetail(cmd.OutOrStdout(), p.look(cmd.OutOrStdout()), agents[0], time.Now())
				return nil
			}, true)
		}
		startHint = "Start it with: bunker daemon start"
		errNodeOffline = errors.New("the Bunker node isn't running. Start it with: bunker daemon start")
		errNoAgents = errors.New("this Bunker node doesn't run agents. Stop it, then start it again with: bunker daemon start")
	}
}

// startNode launches the bundled daemon with the settings that the Mac app
// uses, so that either one can find it. It keeps running after this command.
func startNode(ctx context.Context, dir, daemon, pin string, more ...string) (started bool, err error) {
	c := agentControl{dir}
	// A node too busy to answer is still running. A second one must not start.
	if nodeAnswers(ctx, c) {
		return false, nil
	}
	if api.Reachable(dir) {
		return false, errors.New("the node is reachable but could not confirm its status. Check the profile and daemon version")
	}
	return launchNode(ctx, dir, daemon, pin, func() bool { return nodeAnswers(ctx, c) }, more...)
}

func launchNode(ctx context.Context, dir, daemon, pin string, ready func() bool, more ...string) (started bool, err error) {
	if !filepath.IsAbs(dir) || !harnessPinned(ctx, daemon, pin) {
		return false, errors.New("the bundled Bunker node is missing or changed. Install the app again")
	}
	cmd := exec.Command(daemon, append([]string{"run", "--profile", dir, "--desktop-lifecycle", "--desktop-review", "--agents"}, more...)...)
	cmd.Env, cmd.Dir = []string{}, "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return false, errNodeOffline
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	limit := time.After(15 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-exited:
			// Another start may have won the profile lock.
			if ready() {
				return false, nil
			}
			return false, errors.New("the Bunker node stopped right after it started")
		case <-limit:
			return true, errors.New("the Bunker node didn't answer in time")
		case <-time.After(150 * time.Millisecond):
			if ready() {
				return true, nil
			}
		}
	}
}

func bundledTool(name string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", errHarness
	}
	return filepath.Join(filepath.Dir(exe), name), nil
}

func daemonCommand(p *product) *cobra.Command {
	var dir string
	root := &cobra.Command{Use: "daemon start|stop|restart", GroupID: groupComputer,
		Short:   "Start or stop the daemon",
		Long:    "The daemon is the Bunker node on this Mac. It keeps running after you close the terminal and the Mac app. Agents that run here stop with it and come back when it starts again.",
		Example: "bunker daemon start\tStart it\nbunker daemon stop\tStop it, and the agents that run here\nbunker daemon restart\tStop it and start it again"}
	var trace bool
	root.PersistentFlags().BoolVar(&trace, "trace", false, "Start it keeping a record of every step, to find a problem with bunker doctor --export")
	root.PersistentFlags().StringVar(&dir, "profile", "", "Absolute path to another node profile (default: the one shared with the Mac app)")
	_ = root.PersistentFlags().MarkHidden("profile")
	root.Args = cobra.ArbitraryArgs
	root.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return cmd.Help()
		}
		return errors.New("daemon takes start, stop or restart. For example: bunker daemon start")
	}
	control := func() agentControl {
		if dir == "" {
			return p.control()
		}
		return agentControl{dir}
	}
	report := func(cmd *cobra.Command, state, text string) error {
		if p.json {
			return p.emit(cmd, map[string]string{"daemon": state})
		}
		_, err := fmt.Fprintln(cmd.OutOrStdout(), text)
		return err
	}
	start := func(cmd *cobra.Command) (bool, error) {
		daemon, err := bundledTool("bunkerd")
		if err != nil {
			return false, err
		}
		if trace {
			return startNode(cmd.Context(), control().dir, daemon, macHarnessDaemon, "--trace")
		}
		return startNode(cmd.Context(), control().dir, daemon, macHarnessDaemon)
	}
	stop := func(cmd *cobra.Command) error {
		return control().call(cmd.Context(), func(ctx context.Context, client *api.Client) error {
			_, err := client.Stop(ctx, &pb.StopRequest{Header: client.Header("")})
			return err
		})
	}
	root.AddCommand(&cobra.Command{Use: "start", Short: "Start it in the background and bring back the agents that ran here", Args: noArgs,
		Long:    "Starts the node in the background. It keeps running when you close the terminal or the Mac app. Agents that ran here start again, and an agent you stopped stays stopped.",
		Example: "bunker daemon start\tStart it",
		RunE: func(cmd *cobra.Command, _ []string) error {
			started, err := start(cmd)
			if err != nil {
				return err
			}
			if !started {
				return report(cmd, "on", "The Bunker node was already running.")
			}
			return report(cmd, "on", "The Bunker node is running.")
		}})
	root.AddCommand(&cobra.Command{Use: "stop", Short: "Stop it and the agents that run here. They come back when it starts again", Args: noArgs,
		Long:    "Stops the node and the clones on this computer. Nothing is removed. While it is off, no agent here answers.",
		Example: "bunker daemon stop\tStop it",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := stop(cmd); errors.Is(err, errNodeOffline) {
				return report(cmd, "off", "The Bunker node was already off.")
			} else if err != nil {
				return err
			}
			return report(cmd, "stopping", "The Bunker node is stopping.")
		}})
	root.AddCommand(&cobra.Command{Use: "restart", Short: "Stop it, wait until it is gone, then start it again", Args: noArgs,
		Long:    "Stops the node, waits until it has let go of its folder, then starts it again. The agents that ran here come back within a few seconds.",
		Example: "bunker daemon restart\tStop it and start it again",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if err := stop(cmd); err != nil && !errors.Is(err, errNodeOffline) {
				return err
			}
			// The old node has to let go of its folder before a new one starts.
			gone := time.After(30 * time.Second)
			for nodeAnswers(ctx, control()) || api.Reachable(control().dir) {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-gone:
					return errors.New("the Bunker node is still stopping. Try again in a moment: bunker daemon start")
				case <-time.After(200 * time.Millisecond):
				}
			}
			// Its last connection can close a moment before the folder is free.
			var err error
			for range 20 {
				if _, err = start(cmd); err == nil {
					return report(cmd, "on", "The Bunker node is running again.")
				}
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(500 * time.Millisecond):
				}
			}
			return err
		}})
	return root
}

// The CLI can select a vault, but it never opens it or receives an
// approval. The node asks the native owner for a specific decision.
func (c agentControl) openOwner(ctx context.Context, action pb.OpenOwnerRequest_Action, selection string) ([32]byte, error) {
	var owner [32]byte
	if action == pb.OpenOwnerRequest_ACTION_SETUP && selection == "" && c.dir != defaultProfile() {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return owner, errors.New("choose your owner vault with --vault")
		}
		selection = filepath.Join(home, ".bunker-owner", "owner.vault")
	}
	if selection != "" {
		var err error
		selection, err = filepath.Abs(selection)
		if err != nil || filepath.Base(selection) != "owner.vault" {
			return owner, errors.New("select an owner.vault file in its own private folder")
		}
	}
	err := c.call(ctx, func(ctx context.Context, client *api.Client) error {
		r, err := client.OpenOwner(ctx, &pb.OpenOwnerRequest{Header: client.Header(""), Action: action, Selection: selection})
		if err != nil {
			return err
		}
		if !records.ValidIssuer(r.GetOwner()) {
			return api.ErrOwnerRefused
		}
		owner = [32]byte(r.Owner)
		return nil
	})
	return owner, ownerCallError(ctx, err)
}

func ownerCallError(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%w. The window was cancelled or timed out", errDecision)
	case errors.Is(err, errNoAgents):
		return errors.New("this node cannot request an owner decision. Restart it with the updated Bunker app")
	case errors.Is(err, errAgentState):
		return errors.New("the owner decision was refused. Check the selected vault and the agent's current state")
	}
	return err
}

func (c agentControl) approveOwner(ctx context.Context, a *pb.Agent, decision []byte, activate bool) (*pb.Agent, error) {
	var agent *pb.Agent
	err := c.call(ctx, func(ctx context.Context, client *api.Client) error {
		q := &pb.OwnerAgentRequest{Header: client.Header(""), Agent: a.Id, Release: a.Release, Owner: a.Owner, Decision: decision}
		method := client.ApproveAgentRelease
		if activate {
			method = client.ApproveAgentActivation
		}
		r, err := method(ctx, q)
		if err != nil {
			return err
		}
		agent = r.Agent
		if !bytes.Equal(agent.Component, a.Component) || agent.State == pb.Agent_STATE_PREPARED ||
			(activate && !bytes.Equal(agent.Activation, decision)) {
			return api.ErrOwnerRefused
		}
		return nil
	})
	return agent, ownerCallError(ctx, err)
}

func deployAgentCommand(control func() agentControl, show func(*cobra.Command, []*pb.Agent) error) *cobra.Command {
	return macDeployBuild(control, show, false)
}

func macDeployBuild(control func() agentControl, show func(*cobra.Command, []*pb.Agent) error, website bool) *cobra.Command {
	var pin, recordPin string
	var name, vault, input, tier string
	var minutes uint32
	cmd := &cobra.Command{Use: "deploy BUILD_DIR", Short: "Sign a tested build and run it as three clones on this Mac", Args: cobra.ExactArgs(1),
		Long: "Sign a tested build and run it as three clones on this Mac.\n\nThe folder comes from bunker wasm build or bunker wasm create. You sign twice in a native window: first the release, then permission to answer requests. The agent keeps running after this command and after you close the Mac app.",
		Example: "  bunker agents deploy ./prover-build --name prover\n" +
			"  bunker agents deploy ./prover-build --name prover --input hello --minutes 30\n" +
			"  bunker agents deploy ./prover-build --name prover --tier standard"}
	cmd.Flags().StringVar(&name, "name", "", "Name for the agent: lowercase letters, digits and dashes (default: the folder's name)")
	cmd.Flags().StringVar(&vault, "vault", "", "Your encrypted owner vault (default: ~/.bunker-owner/owner.vault, created on first use)")
	if website {
		input = sitebuild.Probe
		bindUniqueString(cmd, "sha256", "Expected SHA-256 of agent.wasm", &pin)
		bindUniqueString(cmd, "receipt-sha256", "Expected SHA-256 of receipt.json", &recordPin)
	} else {
		cmd.Flags().StringVar(&input, "input", "", "The public test input that the build was tested with")
	}
	cmd.Flags().Uint32Var(&minutes, "minutes", 60, "How long the agent may run, up to 60")
	cmd.Flags().StringVar(&tier, "tier", "minimal", "Most memory the agent may use: minimal (512 MB), standard (1 GB) or performance (4 GB)")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		say := func(text string) { fmt.Fprintln(cmd.ErrOrStderr(), text) }
		ctx := cmd.Context()
		build, err := filepath.Abs(args[0])
		if err == nil {
			build, err = filepath.EvalSymlinks(build)
		}
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("there is no folder at that path. Compile and test an agent first, then pass the folder you saved it in")
		}
		if err != nil {
			return errors.New("cannot open that build folder")
		}
		if name == "" {
			name = strings.ToLower(filepath.Base(build))
		}
		if !rpc.ValidAgentName(name) {
			return errors.New("choose a name with --name, using lowercase letters, digits and dashes")
		}
		if len(input) > 1024 {
			return errors.New("use 1 to 60 minutes and at most 1 KiB of test input")
		}
		options, err := deploymentOptions(cmd, "legacy", tier, 0, minutes)
		if err != nil {
			return err
		}
		c := control()
		if err := c.ensure(ctx); err != nil {
			return err
		}
		terms, err := c.deploymentTerms(ctx, options)
		if err != nil {
			return err
		}
		d, receipt, err := c.reviewBuild(ctx, build, input)
		if err != nil {
			return err
		}
		if website && (!sitebuild.Pins(receipt) || pin != "" && pin != receipt.Component || recordPin != "" && recordPin != buildHex(d.receipt)) {
			return errSitePackage
		}
		d.name, d.seconds, d.memory, d.request = name, terms.Seconds, terms.MemoryBytes, rand.Text()
		a, err := launchAgent(ctx, c, d, receipt, vault, false, say)
		if err != nil {
			return err
		}
		say(name + " is alive. It answered its test over the network.")
		return show(cmd, []*pb.Agent{a})
	}
	return cmd
}

// The first clone compiles the program, then the others fetch and compile it.
// On resume the snapshot has a component digest but no byte count. Allow
// enough time for the largest accepted component, up to the release expiry.
func cloneStartupContext(ctx context.Context, expiresUnix uint64, size int) (context.Context, context.CancelFunc) {
	if size == 0 {
		size = artifacts.MaxSize
	}
	deadline := time.Now().Add(time.Minute + 2*runtime.StartAllowance(size))
	if expiry := time.Unix(int64(expiresUnix), 0); expiry.Before(deadline) {
		deadline = expiry
	}
	return context.WithDeadline(ctx, deadline)
}

// launchAgent takes a reviewed build to three serving clones. The owner signs
// twice in a native window: the release, then permission to answer.
func launchAgent(ctx context.Context, c agentControl, d agentDeployment, receipt wasmapp.Receipt, vault string, prepareOnly bool, say func(string)) (*pb.Agent, error) {
	daemon, err := bundledTool("bunkerd")
	if err != nil {
		return nil, err
	}
	if started, err := startNode(ctx, c.dir, daemon, macHarnessDaemon); err != nil {
		return nil, err
	} else if started {
		say("Started the Bunker node.")
	}
	// Two agents with one name can't be told apart by name afterwards.
	agents, err := c.list(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		if a.Name == d.name && a.State != pb.Agent_STATE_EXPIRED {
			return nil, errors.New("an agent called " + d.name + " already exists here. Retire it first, or choose another name with --name")
		}
	}
	action := pb.OpenOwnerRequest_ACTION_SETUP
	if vault != "" {
		action = pb.OpenOwnerRequest_ACTION_OPEN
	}
	owner, err := c.openOwner(ctx, action, vault)
	if err != nil {
		return nil, err
	}
	d.owner = owner
	draft, err := c.prepare(ctx, d)
	if err != nil {
		return nil, err
	}
	terms, err := c.deploymentTerms(ctx, &pb.DeploymentTermsRequest{Scope: "existing", Agent: draft.Agent.Id, Release: draft.Agent.Release})
	if err != nil {
		return nil, err
	}
	if terms.MemoryBytes != d.memory || terms.Seconds != d.seconds || draft.Agent.ExpiresUnix-draft.Agent.CreatedUnix != uint64(d.seconds) {
		return nil, errAgentState
	}
	say(fmt.Sprintf("Release %x has %d bytes of memory per clone and expires %s.", draft.Agent.Release, terms.MemoryBytes,
		time.Unix(int64(draft.Agent.ExpiresUnix), 0).Format(time.RFC3339)))
	if prepareOnly {
		return draft.Agent, nil
	}
	say("A window asks for your signature twice: first to release the agent, then to let it answer.")
	id, release := draft.Agent.Id, draft.Agent.Release
	// A timeout may hide a successful enrollment. Only a native refusal
	// means the owner left the release unsigned.
	if _, err := c.approveOwner(ctx, draft.Agent, d.component[:], false); err != nil {
		if errors.Is(err, errDecision) {
			clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, _ = c.change(clean, draft.Agent, pb.ChangeAgentRequest_CHANGE_REMOVE, 0)
		}
		return nil, err
	}
	say("Starting three clones of " + d.name + "…")
	if runtime.StartAllowance(d.size) > 0 {
		say("A program this large takes a few minutes to prepare on each clone.")
	}
	boot, cancel := cloneStartupContext(ctx, draft.Agent.ExpiresUnix, d.size)
	defer cancel()
	if _, err := c.until(boot, [32]byte(id), pb.Agent_STATE_READY); err != nil {
		return nil, err
	}
	proof, err := c.prove(ctx, id, release)
	if err != nil {
		return nil, err
	}
	if _, err := c.approveOwner(ctx, draft.Agent, proof.Activation, true); err != nil {
		return nil, err
	}
	serve, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	a, err := c.until(serve, [32]byte(id), pb.Agent_STATE_SERVING)
	if err != nil {
		return nil, err
	}
	answer, err := c.query(ctx, id, release, receipt.Route, d.input)
	if err != nil {
		return nil, err
	}
	if buildHex(sha256.Sum256(answer.Reply)) != receipt.Expected {
		return nil, errors.New("the running agent gave a different answer than its build test")
	}
	return a, nil
}

// The node checks both the pinned toolchain and the component bytes.
// Prepare will bind the resulting digests to the exact build it loads.
func (c agentControl) reviewBuild(ctx context.Context, dir, input string) (agentDeployment, wasmapp.Receipt, error) {
	d := agentDeployment{build: dir, input: []byte(input)}
	review, err := c.inspectBuild(ctx, dir)
	if err != nil {
		return d, wasmapp.Receipt{}, err
	}
	receipt, err := wasmapp.ParseReceipt(review.GetReceipt())
	component, ok := wasmapp.Digest(receipt.Component)
	if err != nil || !ok || review.GetComponentBytes() == 0 || review.GetComponentBytes() > artifacts.MaxSize {
		return d, receipt, errors.New("that folder has no finished, tested build")
	}
	if receipt.Input != buildHex(sha256.Sum256(d.input)) {
		return d, receipt, errors.New("pass the same test input as the build, with --input")
	}
	d.component, d.receipt, d.size = component, sha256.Sum256(review.Receipt), int(review.ComponentBytes)
	return d, receipt, nil
}
