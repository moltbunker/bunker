package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"bunker.local/node/internal/api"
	pb "bunker.local/node/internal/rpc/controlv1"
)

// aliveClones counts the clones that passed their last check.
func aliveClones(a *pb.Agent) (alive int) {
	for _, c := range a.Clones {
		if c.State == pb.Clone_STATE_SERVING {
			alive++
		}
	}
	return alive
}

// isAlive says whether an agent answers requests right now.
func isAlive(a *pb.Agent) bool {
	return (a.State == pb.Agent_STATE_SERVING || a.State == pb.Agent_STATE_DEGRADED) && aliveClones(a) > 0
}

func span(d time.Duration) string {
	plural := func(n int, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d >= 48*time.Hour:
		return plural(int(d/(24*time.Hour)), "day")
	case d >= 2*time.Hour:
		return plural(int(d/time.Hour), "hour")
	case d >= time.Minute:
		return plural(int(d/time.Minute), "minute")
	case d > 0:
		return "under a minute"
	}
	return "none"
}

// runtimeLeft is how long an agent may still run. It is low when less than a
// tenth of its whole runtime is left.
func runtimeLeft(a *pb.Agent, now time.Time) (text string, low bool) {
	left := time.Unix(int64(a.ExpiresUnix), 0).Sub(now)
	whole := time.Duration(a.ExpiresUnix-min(a.CreatedUnix, a.ExpiresUnix)) * time.Second
	return span(left), left < whole/10
}

// agentWords describes an agent that isn't simply alive.
func agentWords(a *pb.Agent) string {
	switch a.State {
	case pb.Agent_STATE_SERVING, pb.Agent_STATE_DEGRADED:
		return "alive"
	case pb.Agent_STATE_STOPPED:
		return "stopped"
	case pb.Agent_STATE_EXPIRED:
		return "out of runtime"
	}
	failed := 0
	for _, c := range a.Clones {
		if c.State == pb.Clone_STATE_FAILED {
			failed++
		}
	}
	if len(a.Clones) > 0 && failed == len(a.Clones) {
		return "could not start"
	}
	return "starting"
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

func cloneWords(c *pb.Clone) (text string, ok bool) {
	switch c.State {
	case pb.Clone_STATE_SERVING:
		return "alive", true
	case pb.Clone_STATE_STOPPED:
		return "stopped", false
	case pb.Clone_STATE_FAILED:
		return "went dark" + problemText(c.Problem), false
	case pb.Clone_STATE_REPLACING:
		return "went dark, a new clone is starting", false
	case pb.Clone_STATE_CHECKING:
		return "being checked", false
	}
	return "starting", false
}

type agentView struct {
	agentJSON
	ClonesAlive int   `json:"clones_alive"`
	ClonesTotal int   `json:"clones_total"`
	Alive       bool  `json:"alive"`
	SecondsLeft int64 `json:"seconds_left"`
}

func viewAgents(agents []*pb.Agent, now time.Time) []agentView {
	out := make([]agentView, 0, len(agents))
	for i, v := range describeAgents(agents) {
		a := agents[i]
		left := max(int64(a.ExpiresUnix)-now.Unix(), 0)
		out = append(out, agentView{v, aliveClones(a), len(a.Clones), isAlive(a), left})
	}
	return out
}

// notes lists what needs the owner's eye, one line for each thing.
func notes(agents []*pb.Agent, now time.Time) (out []string) {
	for _, a := range agents {
		if a.State == pb.Agent_STATE_STOPPED || a.State == pb.Agent_STATE_EXPIRED {
			continue
		}
		for _, c := range a.Clones {
			if words, ok := cloneWords(c); !ok && c.State != pb.Clone_STATE_STARTING && c.State != pb.Clone_STATE_READY && c.State != pb.Clone_STATE_CHECKING {
				out = append(out, fmt.Sprintf("%s: clone %d %s.", a.Name, c.Slot, words))
			}
		}
		if left, low := runtimeLeft(a, now); low {
			out = append(out, fmt.Sprintf("%s has %s of runtime left.", a.Name, left))
		}
	}
	return out
}

func writeNotes(w io.Writer, l look, lines []string) {
	for i, line := range lines {
		if i == 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w, l.warn("▲ "+line))
	}
}

func writeList(w io.Writer, l look, agents []*pb.Agent, now time.Time) {
	if len(agents) == 0 {
		fmt.Fprintln(w, "No agents yet.")
		fmt.Fprintln(w, l.soft("Make one with ")+l.command("bunker new NAME")+l.soft(", then ")+l.command("bunker deploy ./NAME"))
		return
	}
	width := len("NAME")
	for _, a := range agents {
		width = max(width, len(a.Name))
	}
	fmt.Fprintln(w, l.soft(pad("NAME", width+3)+pad("CLONES", 13)+pad("RUNTIME LEFT", 17)+pad("STATE", 17)+"ID"))
	for _, a := range agents {
		alive := aliveClones(a)
		left, low := runtimeLeft(a, now)
		if left = pad(left, 17); low && a.State != pb.Agent_STATE_EXPIRED && a.State != pb.Agent_STATE_STOPPED {
			left = l.warn(left)
		}
		fmt.Fprintf(w, "%s%s%s%s%s%s\n", pad(a.Name, width+3), l.dots(alive, len(a.Clones)), pad(fmt.Sprintf(" %d of %d", alive, len(a.Clones)), 13-len(a.Clones)),
			left, pad(agentWords(a), 17), l.soft(hex.EncodeToString(a.Id[:6])))
	}
	writeNotes(w, l, notes(agents, now))
}

func writeDetail(w io.Writer, l look, a *pb.Agent, now time.Time) {
	alive := aliveClones(a)
	state := fmt.Sprintf("%d of %d clones alive", alive, len(a.Clones))
	if !isAlive(a) {
		state = agentWords(a)
	}
	fmt.Fprintf(w, "%s  %s\n\n", l.bold(a.Name), state)
	for _, c := range a.Clones {
		words, ok := cloneWords(c)
		line := "● " + words
		if !ok {
			line = l.warn("▲ " + words)
		}
		if c.Restarts > 0 {
			line += l.soft("  restarted " + times(int(c.Restarts)))
		}
		fmt.Fprintf(w, "  %s%s\n", pad(fmt.Sprintf("Clone %d", c.Slot), 14), line)
	}
	left, low := runtimeLeft(a, now)
	if low {
		left = l.warn(left)
	}
	row := func(name, value string) { fmt.Fprintf(w, "  %s%s\n", l.soft(pad(name, 14)), value) }
	fmt.Fprintln(w)
	row("Runtime left", left)
	row("Deployed", time.Unix(int64(a.CreatedUnix), 0).Format("2 January 2006, 15:04"))
	if a.DataNodes != 0 {
		row("Runs on", "hosting nodes")
	} else {
		row("Runs on", "this computer")
	}
	if a.SiteUrl != "" {
		row("Site address", a.SiteUrl)
		row("Release", hex.EncodeToString(a.Release))
	}
	row("Answers to", strings.Join(a.Routes, ", "))
	if a.Source != "" {
		row("Built from", describeSource(a.Source))
	}
	if a.Follow != "" {
		row("Follows", followWords(a.Follow)+" on GitHub")
	}
	if a.Update != "" {
		words, next := updateWords(a)
		if !a.UpdateBuilt {
			words = l.warn("▲ " + words)
		}
		row("New version", words)
		row("", l.soft(next))
	}
	row("ID", hex.EncodeToString(a.Id))
}

func followWords(follow string) string {
	if follow == "HEAD" {
		return "the main branch"
	}
	return follow
}

// sourceLink writes a source as the link that deploys exactly that version.
func sourceLink(source string) string {
	repo, rest, ok := strings.Cut(source, "@")
	if !ok || len(rest) < 40 {
		return source
	}
	return "https://" + repo + "/tree/" + rest
}

// updateWords says what was found, and what the owner can do about it. A
// new version never goes live by itself.
func updateWords(a *pb.Agent) (words, next string) {
	_, rest, _ := strings.Cut(a.Update, "@")
	commit := "commit " + rest[:min(12, len(rest))]
	if !a.UpdateBuilt {
		return commit + " can't be built on this computer. " + a.Name + " keeps running as it is",
			"See why: bunker deploy " + sourceLink(a.Update) + " --plan"
	}
	return commit + " is built and tested. It is not live",
		"To go live: bunker retire " + a.Name + ", then bunker deploy " + sourceLink(a.Update)
}

// describeSource writes a source name for a person.
func describeSource(source string) string {
	repo, rest, ok := strings.Cut(source, "@")
	if !ok || len(rest) < 40 {
		return source
	}
	out := repo + ", commit " + rest[:12]
	if folder := strings.TrimPrefix(rest[40:], "/"); folder != "" {
		out += ", folder " + folder
	}
	return out
}

func (p *product) find(ctx context.Context, name string) (agentControl, *pb.Agent, error) {
	c := p.control()
	agents, err := c.list(ctx)
	if err != nil {
		return c, nil, err
	}
	a, err := pickAgent(agents, name)
	return c, a, err
}

func lsCommand(p *product) *cobra.Command {
	var all bool
	cmd := &cobra.Command{Use: "ls", GroupID: groupAgents, Args: noArgs,
		Short:   "List your agents",
		Long:    "Shows what is alive, how many clones passed their last check and how much runtime is left.",
		Example: "bunker ls\tEvery agent that can still run\nbunker ls --all\tAlso the ones that ran out of runtime\nbunker ls --json\tFor scripts and coding agents",
		RunE: func(cmd *cobra.Command, _ []string) error {
			agents, err := p.control().list(cmd.Context())
			if err != nil {
				return err
			}
			if !all {
				kept := agents[:0]
				for _, a := range agents {
					if a.State != pb.Agent_STATE_EXPIRED {
						kept = append(kept, a)
					}
				}
				agents = kept
			}
			if p.json {
				return p.emit(cmd, viewAgents(agents, time.Now()))
			}
			writeList(cmd.OutOrStdout(), p.look(cmd.OutOrStdout()), agents, time.Now())
			return nil
		}}
	cmd.Flags().BoolVar(&all, "all", false, "Include agents that ran out of runtime")
	return cmd
}

func showCommand(p *product) *cobra.Command {
	var watch bool
	cmd := &cobra.Command{Use: "show NAME", GroupID: groupAgents, Args: oneName,
		Short:   "See one agent up close",
		Long:    "Its clones, how much runtime is left and what it answers to.",
		Example: "bunker show prover\tEverything about one agent\nbunker show prover --watch\tKeep it on screen and up to date",
		RunE: func(cmd *cobra.Command, args []string) error {
			c, a, err := p.find(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			l := p.look(w)
			print := func(a *pb.Agent) error {
				if p.json {
					return p.emit(cmd, viewAgents([]*pb.Agent{a}, time.Now())[0])
				}
				if watch && l.color {
					fmt.Fprint(w, "\x1b[H\x1b[2J")
				}
				writeDetail(w, l, a, time.Now())
				if watch {
					fmt.Fprintln(w, "\n"+l.soft("Stop watching with Ctrl+C"))
				}
				return nil
			}
			if !watch {
				return print(a)
			}
			id := [32]byte(a.Id)
			err = c.watch(cmd.Context(), func(agents []*pb.Agent) error {
				for _, a := range agents {
					if [32]byte(a.Id) == id {
						return print(a)
					}
				}
				return errors.New(a.Name + " is gone. It was retired or removed")
			})
			switch {
			case errors.Is(err, context.Canceled):
				return nil
			case err != nil && !api.Reachable(c.dir):
				return errNodeOffline
			}
			return err
		}}
	cmd.Flags().BoolVar(&watch, "watch", false, "Update until you press Ctrl+C")
	return cmd
}

func oneName(_ *cobra.Command, args []string) error {
	if len(args) != 1 {
		return errors.New("which agent? Add its name. See them all with: bunker ls")
	}
	return nil
}

func askCommand(p *product) *cobra.Command {
	var raw bool
	var route string
	cmd := &cobra.Command{Use: "ask NAME [TEXT]", GroupID: groupAgents,
		Short:   "Send an agent a question",
		Long:    "Sends public text to one clone and prints the answer. Without TEXT it reads the question from a pipe. Anyone who can reach a clone can ask it, so never send a secret.",
		Example: "bunker ask prover \"hello\"\tOne question\ncat paper.txt | bunker ask prover\tSend a file\nbunker ask prover \"hello\" --raw\tThe answer's exact bytes, for a pipe",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) < 1 || len(args) > 2 {
				return errors.New("ask needs an agent and a question. For example: bunker ask prover \"hello\"")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			var input []byte
			if len(args) == 2 {
				input = []byte(args[1])
			} else {
				in := cmd.InOrStdin()
				if f, ok := in.(*os.File); ok && isTerminal(f) {
					return errors.New("what do you want to ask? Add the text, or pipe a file in")
				}
				var err error
				if input, err = io.ReadAll(io.LimitReader(in, 256<<10+1)); err != nil || len(input) > 256<<10 {
					return errors.New("a question can be at most 256 KiB")
				}
			}
			c, a, err := p.find(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if route == "" {
				route = a.Routes[0]
			} else if !slices.Contains(a.Routes, route) {
				return errors.New(a.Name + " has no such route. It answers to: " + strings.Join(a.Routes, ", "))
			}
			answer, err := c.query(cmd.Context(), a.Id, a.Release, route, input)
			if errors.Is(err, errAgentBusy) {
				// A clone doesn't say why it gave no answer. Its own
				// records do, under the request's ID.
				said := errors.New("no clone answered. They may be busy, or this question is more than the agent can handle. Try again, or look at it with: bunker show " + a.Name)
				var asked requestError
				if errors.As(err, &asked) {
					return requestError{said, asked.id}
				}
				return said
			}
			if err != nil {
				return err
			}
			if p.json {
				reply := struct {
					Clone uint32  `json:"clone"`
					Text  *string `json:"reply,omitempty"`
					Bytes []byte  `json:"reply_base64"`
				}{Clone: answer.Slot, Bytes: answer.Reply}
				if plainReply(answer.Reply) {
					text := string(answer.Reply)
					reply.Text = &text
				}
				return p.emit(cmd, reply)
			}
			if raw {
				_, err = cmd.OutOrStdout().Write(answer.Reply)
				return err
			}
			if err := printReply(cmd.OutOrStdout(), answer.Reply); err != nil {
				return err
			}
			p.say(cmd, p.look(cmd.ErrOrStderr()).soft(fmt.Sprintf("Clone %d answered.", answer.Slot)))
			return nil
		}}
	cmd.Flags().BoolVar(&raw, "raw", false, "Print only the answer, byte for byte")
	cmd.Flags().StringVar(&route, "route", "", "Which of the agent's routes to ask (default: its first)")
	return cmd
}

func retireCommand(p *product) *cobra.Command {
	return &cobra.Command{Use: "retire NAME", GroupID: groupAgents, Args: oneName,
		Short:   "Stop an agent for good",
		Long:    "Stops every clone and removes the agent from this computer. It can't be brought back, so deploy it again if you need it later.",
		Example: "bunker retire prover\tAsk first, then stop\nbunker retire prover --yes\tDon't ask, for scripts",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			c, a, err := p.find(ctx, args[0])
			if err != nil {
				return err
			}
			if ok, err := p.confirm(cmd, "Retire "+a.Name+"? Its clones stop and it is removed from this computer."); err != nil {
				return err
			} else if !ok {
				return errors.New("nothing was changed")
			}
			if a.State != pb.Agent_STATE_STOPPED && a.State != pb.Agent_STATE_EXPIRED && a.State != pb.Agent_STATE_PREPARED {
				if a, err = c.change(ctx, a, pb.ChangeAgentRequest_CHANGE_STOP, 0); err != nil {
					return err
				}
			}
			if a, err = c.change(ctx, a, pb.ChangeAgentRequest_CHANGE_REMOVE, 0); err != nil {
				return err
			}
			if p.json {
				return p.emit(cmd, struct {
					ID      string `json:"id"`
					Name    string `json:"name"`
					Retired bool   `json:"retired"`
				}{hex.EncodeToString(a.Id), a.Name, true})
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), a.Name+" is retired.")
			return err
		}}
}

type nodeView struct {
	Daemon      string   `json:"daemon"`
	Agents      int      `json:"agents"`
	AgentsAlive int      `json:"agents_alive"`
	ClonesAlive int      `json:"clones_alive"`
	ClonesTotal int      `json:"clones_total"`
	NeedsYou    []string `json:"needs_you"`
}

// nodeState asks the node once. Off is an answer, not an error.
func (p *product) nodeState(ctx context.Context, now time.Time) (nodeView, []*pb.Agent, error) {
	v := nodeView{Daemon: "on", NeedsYou: []string{}}
	agents, err := p.control().list(ctx)
	switch {
	case errors.Is(err, errNodeOffline):
		v.Daemon = "off"
		return v, nil, nil
	case errors.Is(err, errNoAgents):
		v.NeedsYou = append(v.NeedsYou, "This node was started without agents.")
		return v, nil, nil
	case err != nil:
		return v, nil, err
	}
	for _, a := range agents {
		if a.State == pb.Agent_STATE_EXPIRED {
			continue
		}
		v.Agents++
		if isAlive(a) {
			v.AgentsAlive++
		}
		v.ClonesAlive += aliveClones(a)
		v.ClonesTotal += len(a.Clones)
	}
	v.NeedsYou = append(v.NeedsYou, notes(agents, now)...)
	return v, agents, nil
}

func headline(v nodeView) string {
	switch {
	case v.Daemon != "on":
		return "The Bunker node is off."
	case v.Agents == 0:
		return "No agents yet."
	case v.AgentsAlive == 1 && v.Agents == 1:
		return "1 agent is alive."
	case v.AgentsAlive == v.Agents:
		return fmt.Sprintf("%d agents are alive.", v.Agents)
	}
	return fmt.Sprintf("%d of %d agents are alive.", v.AgentsAlive, v.Agents)
}

func statusCommand(p *product) *cobra.Command {
	return &cobra.Command{Use: "status", GroupID: groupComputer, Args: noArgs,
		Short:   "Is everything all right?",
		Long:    "A short summary of the node on this computer, your agents and anything that needs you.",
		Example: "bunker status\tShort summary\nbunker status --json\tFor scripts",
		RunE: func(cmd *cobra.Command, _ []string) error {
			v, _, err := p.nodeState(cmd.Context(), time.Now())
			if err != nil {
				return err
			}
			if p.json {
				return p.emit(cmd, v)
			}
			w := cmd.OutOrStdout()
			l := p.look(w)
			fmt.Fprintln(w, l.bold(headline(v)))
			if v.Daemon != "on" {
				fmt.Fprintln(w, l.soft("Nothing can be confirmed while it is off. ")+l.soft(startHint))
				return nil
			}
			fmt.Fprintf(w, "\n  %son\n", l.soft(pad("Daemon", 12)))
			if v.ClonesTotal > 0 {
				fmt.Fprintf(w, "  %s%d of %d alive at their last check\n", l.soft(pad("Clones", 12)), v.ClonesAlive, v.ClonesTotal)
			}
			writeNotes(w, l, v.NeedsYou)
			return nil
		}}
}

// startHint says how to start the node. The packaged Mac build replaces it.
var startHint = "Start it with: bunkerd run --profile FOLDER"

type check struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Text string `json:"text"`
	Fix  string `json:"fix,omitempty"`
}

// Each client renders the same authenticated measurements from the node.
// Checking a stopped node must not start it or launch a local probe.
var platformChecks func(*pb.DiagnosticsReply) []check

func gigabytes(n uint64) string { return fmt.Sprintf("%.1f GB", float64(n)/(1<<30)) }

func (c agentControl) diagnostics(ctx context.Context) (*pb.DiagnosticsReply, error) {
	var r *pb.DiagnosticsReply
	err := c.read(ctx, func(ctx context.Context, client *api.Client) error {
		var err error
		r, err = client.GetDiagnostics(ctx, &pb.DiagnosticsRequest{Header: client.Header("")})
		return err
	})
	return r, err
}

func (p *product) checks(ctx context.Context) []check {
	r, err := p.control().diagnostics(ctx)
	switch {
	case errors.Is(err, errNodeBusy):
		return []check{{"Daemon", false, "on, and too busy to answer", "Try again in a moment."}}
	case errors.Is(err, errNodeOffline):
		return []check{{"Daemon", false, "off", startHint}}
	case err != nil:
		return []check{{"Daemon", false, "could not confirm this computer's diagnostics", "Check the selected node and use matching versions of bunker and bunkerd."}}
	}
	out := []check{{Name: "Daemon", OK: true, Text: "on"}}
	if r.Agents {
		out = append(out, check{Name: "Agents", OK: true, Text: "this node can run agents"})
	} else {
		out = append(out, check{"Agents", false, "this node was started without agents", strings.TrimPrefix(errNoAgents.Error(), "this Bunker node doesn't run agents. ")})
	}
	if platformChecks != nil {
		out = append(out, platformChecks(r)...)
	}
	return append(out, hostChecks(r)...)
}

// Rough guards for the doctor. The node itself decides, from what it measures
// at that moment, whether a new agent fits.
const (
	doctorMemory = 1 << 30
	doctorDisk   = 2 << 30
)

func hostChecks(r *pb.DiagnosticsReply) (out []check) {
	if free := r.MemoryFree; r.MemoryKnown {
		c := check{Name: "Memory", OK: free >= doctorMemory, Text: gigabytes(free) + " free"}
		if !c.OK {
			c.Text += ". A new agent needs about 1 GB"
			c.Fix = "Close a few apps, or retire an agent, to free memory."
		}
		out = append(out, c)
	} else {
		out = append(out, check{Name: "Memory", Text: "the node could not measure free memory"})
	}
	if free := r.DiskFree; r.DiskKnown {
		c := check{Name: "Disk", OK: free >= doctorDisk, Text: gigabytes(free) + " free"}
		if !c.OK {
			c.Text += ". Agents need at least 2 GB"
			c.Fix = "Free some disk space."
		}
		out = append(out, c)
	} else {
		out = append(out, check{Name: "Disk", Text: "the node could not measure free disk space"})
	}
	return out
}

func doctorCommand(p *product) *cobra.Command {
	var file string
	cmd := &cobra.Command{Use: "doctor", GroupID: groupComputer, Args: noArgs,
		Short:   "Find and explain problems",
		Long:    "Checks the node, its programs, memory and disk on this computer, and says how to fix what it finds. With --export it also writes a report for someone who helps you: these checks and the node's own records of steps that failed or were slow. The report holds no keys, no folder names and nothing that an agent was asked or answered.",
		Example: "bunker doctor\tCheck everything\nbunker doctor --json\tFor scripts\nbunker doctor --export report.json\tWrite a report to share",
		RunE: func(cmd *cobra.Command, _ []string) error {
			list := p.checks(cmd.Context())
			healthy := true
			for _, c := range list {
				healthy = healthy && c.OK
			}
			if file != "" {
				if err := p.export(cmd.Context(), file, healthy, list); err != nil {
					return err
				}
				if !p.json {
					fmt.Fprintln(cmd.OutOrStdout(), "The report is written.")
					fmt.Fprintln(cmd.OutOrStdout())
				}
			}
			if p.json {
				return p.emit(cmd, struct {
					OK     bool    `json:"ok"`
					Checks []check `json:"checks"`
				}{healthy, list})
			}
			w := cmd.OutOrStdout()
			l := p.look(w)
			var fixes []string
			for _, c := range list {
				line := "● " + pad(c.Name, 12) + c.Text
				if !c.OK {
					line = l.warn("▲ " + pad(c.Name, 12) + c.Text)
					if c.Fix != "" {
						fixes = append(fixes, c.Fix)
					}
				}
				fmt.Fprintln(w, "  "+line)
			}
			fmt.Fprintln(w)
			if healthy {
				fmt.Fprintln(w, "Everything looks right.")
				return nil
			}
			for _, fix := range fixes {
				fmt.Fprintln(w, l.soft(fix))
			}
			fmt.Fprintln(w, l.soft("Then run ")+l.command("bunker doctor")+l.soft(" again."))
			return nil
		}}
	cmd.Flags().StringVar(&file, "export", "", "Also write a report to this new file")
	return cmd
}
