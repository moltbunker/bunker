package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
)

var errMonitorHealth = errors.New("one or more health checks failed. See the monitor summary")

func monitorCommand(p *product) *cobra.Command {
	var duration, interval time.Duration
	var nodes bool
	cmd := &cobra.Command{Use: "monitor AGENT", GroupID: groupComputer, Args: cobra.ExactArgs(1),
		Short:   "Check clone health and observe recovery after a restart",
		Long:    "Read this node's last checks without invoking the agent. Select an agent by name or full ID. Run once or sample for a fixed duration. Any unhealthy sample fails the run, including a failure that later recovers.",
		Example: "bunker monitor shift --nodes\tCheck a four-node deployment once\nbunker monitor shift --nodes --duration 168h --interval 30s --json\tRecord a week of local observations",
		RunE: func(cmd *cobra.Command, args []string) error {
			c := p.control()
			if !filepath.IsAbs(c.dir) || c.dir != filepath.Clean(c.dir) || c.dir == "/" ||
				cmd.Flags().Changed("node") && p.dir == "" {
				return errors.New("choose an absolute private profile directory with --node")
			}
			if !rpc.ValidAgentName(args[0]) && !hexID.MatchString(args[0]) {
				return errors.New("choose one agent by name or full ID")
			}
			if duration < 0 || duration > 366*24*time.Hour || duration != 0 && duration < time.Second ||
				interval < time.Second || interval > time.Hour {
				return errors.New("choose a duration of 1s through 8784h and a sample interval of 1s through 1h")
			}
			m := cloneMonitor{target: args[0], nodes: nodes}
			return m.run(cmd.Context(), c.monitorSnapshot, duration, interval, cmd.OutOrStdout(), p.json)
		}}
	cmd.Flags().BoolVar(&nodes, "nodes", false, "Require placement on at least four hosting nodes")
	cmd.Flags().DurationVar(&duration, "duration", 0, "Observation window, for example 3s or 168h (default one check)")
	cmd.Flags().DurationVar(&interval, "interval", 30*time.Second, "Time between checks while the daemon answers")
	return cmd
}

// Each check reconnects to the local control socket. ListAgents reads the
// supervisor's snapshot, never sending a test input or contacting a provider.
func (c agentControl) monitorSnapshot(ctx context.Context) (*pb.AgentList, error) {
	if !privatefs.RuntimeDir(c.dir) {
		return nil, errNodeOffline
	}
	var list *pb.AgentList
	err := c.call(ctx, func(ctx context.Context, client *api.Client) error {
		var err error
		list, err = client.ListAgents(ctx, &pb.StatusRequest{Header: client.Header("")})
		return err
	})
	return list, err
}

type cloneMonitor struct {
	target      string
	nodes       bool
	id, release [32]byte
	boot        uint64
}

// Whitelist the measurements. Names, IDs, peer details, routes, agent
// records and raw daemon errors never go into the evidence stream.
type cloneSample struct {
	Kind         string    `json:"kind"`
	At           time.Time `json:"at"`
	State        string    `json:"state"`
	Serving      int       `json:"clones_serving"`
	Replacements int       `json:"replacements"`
	Hosts        uint32    `json:"hosts"`
	BootChanged  bool      `json:"boot_changed"`
	Recovered    bool      `json:"recovered"`
}

type cloneSummary struct {
	Kind        string `json:"kind"`
	Samples     int    `json:"samples"`
	Unhealthy   int    `json:"unhealthy"`
	BootChanges int    `json:"boot_changes"`
	Recoveries  int    `json:"recoveries"`
	LastState   string `json:"last_state"`
	Complete    bool   `json:"complete"`
}

func (m *cloneMonitor) sample(list *pb.AgentList, err error) cloneSample {
	s := cloneSample{Kind: "sample", At: time.Now().UTC()}
	if err != nil {
		switch {
		case errors.Is(err, errNodeOffline):
			s.State = "daemon_unreachable"
		case errors.Is(err, errNodeBusy):
			s.State = "daemon_busy"
		case errors.Is(err, context.DeadlineExceeded):
			s.State = "timeout"
		case errors.Is(err, errNoAgents):
			s.State = "agents_disabled"
		default:
			s.State = "unavailable"
		}
		return s
	}
	s.BootChanged = m.boot != 0 && m.boot != list.Generation
	m.boot = list.Generation
	a, err := pickAgent(list.Agents, m.target)
	if err != nil {
		s.State = "ambiguous"
		if errors.Is(err, errAgentName) {
			s.State = "missing"
		}
		return s
	}
	if len(m.target) != 64 && a.Name != m.target {
		s.State = "missing"
		return s
	}
	// A later deployment with the same name must not count as recovery.
	if m.id == ([32]byte{}) {
		m.id, m.release = [32]byte(a.Id), [32]byte(a.Release)
	}
	if m.id != [32]byte(a.Id) || m.release != [32]byte(a.Release) {
		s.State = "changed"
		return s
	}
	s.Serving, s.Hosts = aliveClones(a), a.DataNodes
	for _, c := range a.Clones {
		if c.Replacement {
			s.Replacements++
		}
	}
	switch {
	case a.ExpiresUnix <= uint64(s.At.Unix()):
		s.State = "expired"
	case m.nodes && s.Hosts < 4:
		s.State = "placement_mismatch"
	case a.State != pb.Agent_STATE_SERVING:
		s.State = agentStateName(a.State)
	case s.Replacements != 0:
		s.State = "replacement"
	default:
		s.State = "healthy"
	}
	return s
}

func (m *cloneMonitor) run(ctx context.Context, read func(context.Context) (*pb.AgentList, error),
	duration, interval time.Duration, out io.Writer, machine bool) error {
	until := time.Now().Add(duration)
	summary := cloneSummary{Kind: "summary"}
	enc := json.NewEncoder(out)
	var delay time.Duration
	for ctx.Err() == nil {
		check, cancel := context.WithTimeout(ctx, 3*time.Second)
		list, err := read(check)
		cancel()
		if ctx.Err() != nil {
			break
		}
		s := m.sample(list, err)
		summary.Samples++
		if s.State != "healthy" {
			summary.Unhealthy++
		} else if summary.LastState != "" && summary.LastState != "healthy" {
			s.Recovered = true
			summary.Recoveries++
		}
		if s.BootChanged {
			summary.BootChanges++
		}
		summary.LastState = s.State
		if machine {
			if enc.Encode(s) != nil {
				return errOutput
			}
		} else if _, err := fmt.Fprintf(out, "%s  %s  %d/3 serving  %d replacements  %d hosts\n",
			s.At.Format(time.RFC3339), s.State, s.Serving, s.Replacements, s.Hosts); err != nil {
			return errOutput
		}
		remaining := time.Until(until)
		if remaining <= 0 {
			summary.Complete = true
			break
		}
		// Back off only when control is unavailable. A live daemon with
		// a missing clone still deserves the regular sample rate.
		if err == nil {
			delay = 0
		} else {
			delay = min(max(interval, delay*2), max(interval, time.Minute))
		}
		select {
		case <-ctx.Done():
		case <-time.After(min(remaining, max(interval, delay))):
		}
	}
	if machine {
		if enc.Encode(summary) != nil {
			return errOutput
		}
	} else if _, err := fmt.Fprintf(out, "%d checks, %d unhealthy, %d boot changes, %d recoveries.\n",
		summary.Samples, summary.Unhealthy, summary.BootChanges, summary.Recoveries); err != nil {
		return errOutput
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if summary.Unhealthy > 0 {
		return errMonitorHealth
	}
	return nil
}
