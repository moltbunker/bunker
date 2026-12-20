package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
	pb "bunker.local/node/internal/rpc/controlv1"
)

var (
	// The packaged Mac build replaces these two with its own start command.
	errNodeOffline = errors.New("the Bunker node isn't running, or --profile names another folder. Start it with: bunkerd run --profile FOLDER")
	errNodeBusy    = errors.New("the Bunker node is busy with other requests. Try again in a moment")
	errNoAgents    = errors.New("this Bunker node doesn't run agents. It has to be started with --agents, from a build that has its worker beside it")
	errAgentName   = errors.New("no such agent. See them all with: bunker ls")
	errAgentState  = errors.New("the agent can't do that right now. Check it with: bunker ls")
	errAgentInput  = errors.New("the node refused this request. Check the build folder, test input and names")
	errAgentBusy   = errors.New("no clone could take this right now. Try again in a moment")
	errAgentFull   = errors.New("this computer has no room for another agent right now. Stop or remove an agent, or free some memory, then try again. The agents it runs are not affected")
	errAgentNodes  = errors.New("fewer than four nodes took this agent. Each clone needs its own node, and one more keeps the spares. Try again later, or run it on this computer")
	errAgentNode   = errors.New("a node that hosts this agent did not answer, so nothing was changed here. Try again in a moment")
	errAgentLarge  = errors.New("this computer lends too little memory or disk to run that agent as three clones. Use a smaller tier or a smaller program")
)

// agentControl reaches the one daemon that runs agents on this machine. It
// opens a connection for each call, so it survives a daemon restart.
type agentControl struct{ dir string }

// Only a signed package can opt into bootstrapping its pinned daemon.
// Standalone clients always connect to the selected node without spawning.
var bootstrapNode func(context.Context, string) error

func (c agentControl) ensure(ctx context.Context) error {
	if bootstrapNode != nil {
		return bootstrapNode(ctx, c.dir)
	}
	return nil
}

func defaultProfile() string {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return ""
	}
	return profile.DefaultDir(home)
}

func (c agentControl) call(ctx context.Context, do func(context.Context, *api.Client) error) error {
	client, err := api.Dial(ctx, c.dir, "cli")
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errNodeOffline
	}
	defer client.Close()
	if err = do(ctx, client); err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	err = c.explain(err)
	// What the node did with a request that ran out of time or found no
	// clone is in its records, under the request's ID.
	if id := client.LastRequest(); id != "" && (errors.Is(err, errAgentBusy) || errors.Is(err, context.DeadlineExceeded)) {
		return requestError{err, id}
	}
	return err
}

// requestError names the request that a failure belongs to.
type requestError struct {
	error
	id string
}

func (e requestError) Unwrap() error { return e.error }

func (c agentControl) explain(err error) error {
	switch status.Code(err) {
	case codes.Unavailable:
		// A node with all its connections taken closes a new one at once.
		if api.Reachable(c.dir) {
			return errNodeBusy
		}
		return errNodeOffline
	case codes.Unimplemented:
		if strings.HasPrefix(status.Convert(err).Message(), "unknown method ") {
			return errors.New("this daemon does not support that command. Update the daemon and client together, then restart the daemon")
		}
		return errNoAgents
	case codes.NotFound:
		return errAgentName
	case codes.FailedPrecondition:
		return errAgentState
	case codes.InvalidArgument:
		return errAgentInput
	case codes.ResourceExhausted:
		// Busy and full share a code. Full is the one that waiting won't fix.
		switch status.Convert(err).Message() {
		case api.ErrAgentFull.Error():
			return errAgentFull
		case api.ErrAgentNodes.Error():
			return errAgentNodes
		case api.ErrAgentNode.Error():
			return errAgentNode
		}
		return errAgentBusy
	case codes.OutOfRange:
		return errAgentLarge
	}
	return controlError(err)
}

// Only reads and stateless queries may retry. A ready clone can still be
// occupied by a health probe when the owner reconnects.
func (c agentControl) read(ctx context.Context, do func(context.Context, *api.Client) error) error {
	return retryAgentRead(ctx, func() error { return c.call(ctx, do) })
}

func retryAgentRead(ctx context.Context, read func() error) error {
	for try := 0; ; try++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := read()
		if try == 4 || !(errors.Is(err, errNodeBusy) || errors.Is(err, errAgentBusy)) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100*time.Millisecond + rand.N(300*time.Millisecond)):
		}
	}
}

func (c agentControl) list(ctx context.Context) (agents []*pb.Agent, err error) {
	err = c.read(ctx, func(ctx context.Context, client *api.Client) error {
		reply, err := client.ListAgents(ctx, &pb.StatusRequest{Header: client.Header("")})
		agents = reply.GetAgents()
		return err
	})
	return agents, err
}

func (c agentControl) get(ctx context.Context, id [32]byte) (*pb.Agent, error) {
	agents, err := c.list(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		if [32]byte(a.Id) == id {
			return a, nil
		}
	}
	return nil, errAgentName
}

func (c agentControl) change(ctx context.Context, a *pb.Agent, change pb.ChangeAgentRequest_Change, slot uint32) (out *pb.Agent, err error) {
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		reply, err := client.ChangeAgent(ctx, &pb.ChangeAgentRequest{Header: client.Header(""), Agent: a.Id, Release: a.Release, Change: change, Slot: slot})
		out = reply.GetAgent()
		return err
	})
	return out, err
}

// follow sets the branch or tag. Only the daemon can record an update.
func (c agentControl) follow(ctx context.Context, a *pb.Agent, follow string) (out *pb.Agent, err error) {
	err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
		reply, err := client.ChangeAgent(ctx, &pb.ChangeAgentRequest{Header: client.Header(""), Agent: a.Id, Release: a.Release,
			Change: pb.ChangeAgentRequest_CHANGE_FOLLOW, Follow: follow})
		out = reply.GetAgent()
		return err
	})
	return out, err
}

// An agent keeps no state, so asking it again is safe.
func (c agentControl) query(ctx context.Context, id, release []byte, route string, input []byte) (out *pb.AgentAnswer, err error) {
	err = c.read(ctx, func(ctx context.Context, client *api.Client) error {
		out, err = client.QueryAgent(ctx, &pb.QueryAgentRequest{Header: client.Header(""), Agent: id, Release: release, Route: route, Input: input})
		return err
	})
	return out, err
}

// pickAgent accepts a name, or the start of an ID. An expired agent gives way
// to a current one with the same name. Anything less clear needs the ID.
func pickAgent(agents []*pb.Agent, name string) (*pb.Agent, error) {
	var current, old []*pb.Agent
	for _, a := range agents {
		if a.Name != name && (len(name) < 8 || !strings.HasPrefix(hex.EncodeToString(a.Id), name)) {
			continue
		}
		if a.State == pb.Agent_STATE_EXPIRED {
			old = append(old, a)
		} else {
			current = append(current, a)
		}
	}
	if len(current) == 0 {
		current = old
	}
	switch len(current) {
	case 0:
		return nil, errAgentName
	case 1:
		return current[0], nil
	}
	return nil, fmt.Errorf("%d agents are called %s. Use the ID from: bunker ls", len(current), name)
}

func agentStateName(s pb.Agent_State) string {
	return strings.ToLower(strings.TrimPrefix(s.String(), "STATE_"))
}

func cloneStateName(s pb.Clone_State) string {
	return strings.ToLower(strings.TrimPrefix(s.String(), "STATE_"))
}

func problemText(p pb.Clone_Problem) string {
	if p == pb.Clone_PROBLEM_CAPACITY {
		return ". This computer has no room for it right now. Check free memory, free disk space and power, then try again"
	}
	if p == pb.Clone_PROBLEM_OTHER {
		return " unexpectedly"
	}
	return ""
}

type cloneJSON struct {
	Slot        uint32 `json:"slot"`
	State       string `json:"state"`
	Provider    string `json:"provider"`
	Spare       string `json:"spare,omitempty"`
	Replacement bool   `json:"replacement"`
	Restarts    uint32 `json:"restarts"`
	Problem     string `json:"problem,omitempty"`
	Lease       uint64 `json:"lease_unix,omitempty"`
}

type agentJSON struct {
	SiteURL    string      `json:"site_url,omitempty"`
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	State      string      `json:"state"`
	Owner      string      `json:"owner"`
	Component  string      `json:"component_sha256"`
	Release    string      `json:"release_sha256"`
	Activation string      `json:"activation_sha256,omitempty"`
	Routes     []string    `json:"routes"`
	Created    uint64      `json:"created_unix"`
	Expires    uint64      `json:"expires_unix"`
	Clones     []cloneJSON `json:"clones"`
	// Where the deploying computer fetched the source: github.com/OWNER/REPO@COMMIT[/FOLDER].
	Source string `json:"source,omitempty"`
	// The branch or tag the daemon looks at for new versions, or HEAD.
	Follow string `json:"follow,omitempty"`
	// The newest other version that was looked at, written like source. It
	// is not live. update_built is false when it could not be built here.
	Update      string `json:"update,omitempty"`
	UpdateBuilt bool   `json:"update_built,omitempty"`
}

func describeAgents(agents []*pb.Agent) []agentJSON {
	out := make([]agentJSON, 0, len(agents))
	for _, a := range agents {
		v := agentJSON{ID: hex.EncodeToString(a.Id), Name: a.Name, State: agentStateName(a.State), Owner: hex.EncodeToString(a.Owner),
			SiteURL:   a.SiteUrl,
			Component: hex.EncodeToString(a.Component), Release: hex.EncodeToString(a.Release), Activation: hex.EncodeToString(a.Activation),
			Routes: a.Routes, Created: a.CreatedUnix, Expires: a.ExpiresUnix, Source: a.Source,
			Follow: a.Follow, Update: a.Update, UpdateBuilt: a.UpdateBuilt}
		for _, c := range a.Clones {
			v.Clones = append(v.Clones, cloneJSON{c.Slot, cloneStateName(c.State), hex.EncodeToString(c.Provider), hex.EncodeToString(c.Spare), c.Replacement, c.Restarts,
				strings.TrimPrefix(strings.ToLower(strings.TrimPrefix(c.Problem.String(), "PROBLEM_")), "unspecified"), c.LeaseUnix})
		}
		out = append(out, v)
	}
	return out
}

func printAgents(w io.Writer, agents []*pb.Agent, now time.Time) error {
	if len(agents) == 0 {
		_, err := fmt.Fprintln(w, "No agents yet. See bunker agents --help for deployment options.")
		return err
	}
	t := tabwriter.NewWriter(w, 0, 4, 3, ' ', 0)
	fmt.Fprintln(t, "NAME\tSTATE\tCLONES\tTIME LEFT\tID")
	for _, a := range agents {
		up := 0
		for _, c := range a.Clones {
			if c.State == pb.Clone_STATE_SERVING || c.State == pb.Clone_STATE_READY {
				up++
			}
		}
		left := "none"
		if end := time.Unix(int64(a.ExpiresUnix), 0); end.After(now) {
			left = end.Sub(now).Round(time.Minute).String()
			if left = strings.TrimSuffix(left, "0s"); left == "" {
				left = "under 1m"
			}
		}
		fmt.Fprintf(t, "%s\t%s\t%d of %d\t%s\t%s\n", a.Name, agentStateName(a.State), up, len(a.Clones), left, hex.EncodeToString(a.Id[:8]))
	}
	if err := t.Flush(); err != nil {
		return err
	}
	for _, a := range agents {
		for _, c := range a.Clones {
			if c.Problem != pb.Clone_PROBLEM_UNSPECIFIED {
				if _, err := fmt.Fprintf(w, "\n%s: clone %d stopped%s.\n", a.Name, c.Slot, problemText(c.Problem)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// plainReply reports whether an answer is text that is safe to show as it is.
func plainReply(reply []byte) bool {
	return utf8.Valid(reply) && strings.IndexFunc(string(reply), func(r rune) bool {
		return r != '\n' && r != '\t' && !unicode.IsPrint(r)
	}) < 0
}

// printReply never lets an agent's answer move the cursor or recolor text.
func printReply(w io.Writer, reply []byte) error {
	text := string(reply)
	if !plainReply(reply) {
		text = strconv.Quote(text)
	}
	_, err := fmt.Fprintln(w, strings.TrimSuffix(text, "\n"))
	return err
}

func agentsCommand() *cobra.Command {
	var dir string
	var asJSON bool
	root := &cobra.Command{Use: "agents", Short: "Manage the agents that this node runs", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
	root.PersistentFlags().StringVar(&dir, "profile", "", "Absolute path to another node profile (default: this account's own node)")
	root.PersistentFlags().BoolVar(&asJSON, "json", false, "Print JSON")
	control := func() agentControl {
		if dir == "" {
			return agentControl{defaultProfile()}
		}
		return agentControl{dir}
	}
	show := func(cmd *cobra.Command, agents []*pb.Agent) error {
		if asJSON {
			return writeBuildOutput(cmd, describeAgents(agents))
		}
		return printAgents(cmd.OutOrStdout(), agents, time.Now())
	}
	list := &cobra.Command{Use: "list", Aliases: []string{"ls"}, Short: "Show every agent on this node", Args: cobra.NoArgs,
		Example: "  bunker agents list\n  bunker agents list --json",
		RunE: func(cmd *cobra.Command, _ []string) error {
			agents, err := control().list(cmd.Context())
			if err != nil {
				return err
			}
			return show(cmd, agents)
		}}
	watch := &cobra.Command{Use: "watch", Short: "Print the agents again each time something changes", Args: cobra.NoArgs,
		Example: "  bunker agents watch",
		RunE: func(cmd *cobra.Command, _ []string) error {
			err := control().watch(cmd.Context(), func(agents []*pb.Agent) error { return show(cmd, agents) })
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		}}
	root.AddCommand(list, watch, preparePublicCommand(control))
	for _, step := range []string{"enroll", "prove", "activate"} {
		root.AddCommand(publicDecisionCommand(control, step))
	}
	for _, spec := range []struct {
		use, short, example string
		change              pb.ChangeAgentRequest_Change
		args                int
	}{
		{"start NAME", "Start a stopped agent", "  bunker agents start prover", pb.ChangeAgentRequest_CHANGE_START, 1},
		{"stop NAME", "Stop an agent and all its clones", "  bunker agents stop prover", pb.ChangeAgentRequest_CHANGE_STOP, 1},
		{"restart NAME SLOT", "Restart one clone (1, 2 or 3)", "  bunker agents restart prover 2", pb.ChangeAgentRequest_CHANGE_RESTART, 2},
		{"remove NAME", "Delete a stopped or expired agent from this machine", "  bunker agents remove prover", pb.ChangeAgentRequest_CHANGE_REMOVE, 1},
	} {
		root.AddCommand(&cobra.Command{Use: spec.use, Short: spec.short, Example: spec.example, Args: cobra.ExactArgs(spec.args),
			RunE: func(cmd *cobra.Command, args []string) error {
				var slot uint64
				if len(args) == 2 {
					var err error
					if slot, err = strconv.ParseUint(args[1], 10, 8); err != nil || slot < 1 || slot > 3 {
						return errors.New("choose clone 1, 2 or 3")
					}
				}
				c := control()
				agents, err := c.list(cmd.Context())
				if err != nil {
					return err
				}
				a, err := pickAgent(agents, args[0])
				if err != nil {
					return err
				}
				if a, err = c.change(cmd.Context(), a, spec.change, uint32(slot)); err != nil {
					return err
				}
				if spec.change == pb.ChangeAgentRequest_CHANGE_REMOVE && !asJSON {
					_, err = fmt.Fprintf(cmd.OutOrStdout(), "Removed %s\n", a.Name)
					return err
				}
				return show(cmd, []*pb.Agent{a})
			}})
	}
	var route string
	ask := &cobra.Command{Use: "ask NAME TEXT", Short: "Send public text to an agent and print its reply", Args: cobra.ExactArgs(2),
		Example: "  bunker agents ask prover \"hello\"",
		RunE: func(cmd *cobra.Command, args []string) error {
			c := control()
			agents, err := c.list(cmd.Context())
			if err != nil {
				return err
			}
			a, err := pickAgent(agents, args[0])
			if err != nil {
				return err
			}
			if route == "" {
				route = a.Routes[0]
			}
			answer, err := c.query(cmd.Context(), a.Id, a.Release, route, []byte(args[1]))
			if err != nil {
				return err
			}
			if asJSON {
				return writeBuildOutput(cmd, struct {
					Provider string `json:"provider"`
					Slot     uint32 `json:"slot"`
					Reply    []byte `json:"reply_base64"`
				}{hex.EncodeToString(answer.Provider), answer.Slot, answer.Reply})
			}
			return printReply(cmd.OutOrStdout(), answer.Reply)
		}}
	ask.Flags().StringVar(&route, "route", "", "Which of the agent's routes to use (default: its first)")
	root.AddCommand(ask)
	if platformAgentCommands != nil {
		root.AddCommand(platformAgentCommands(control, show)...)
	}
	return root
}

// The interactive deployment commands need the bundled local signer.
var platformAgentCommands func(control func() agentControl, show func(*cobra.Command, []*pb.Agent) error) []*cobra.Command

// watch renews its short-lived grant until the caller is done. A new daemon
// boot starts from a full list again.
func (c agentControl) watch(ctx context.Context, each func([]*pb.Agent) error) error {
	var generation, cursor uint64
	for {
		started := time.Now()
		var output error
		err := c.call(ctx, func(ctx context.Context, client *api.Client) error {
			stream, err := client.WatchAgents(ctx, &pb.WatchRequest{Header: client.Header(""), Generation: generation, AfterCursor: cursor})
			if err != nil {
				return err
			}
			for {
				list, err := stream.Recv()
				if err != nil {
					return err
				}
				generation, cursor = list.Generation, list.Cursor
				if output = each(list.Agents); output != nil {
					return output
				}
			}
		})
		if output != nil {
			return output
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// The grant ends after a few seconds by design. A quick failure is real.
		if time.Since(started) < 5*time.Second {
			return err
		}
	}
}
