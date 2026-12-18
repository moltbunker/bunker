//go:build darwin

package main

import (
	"bunker.local/node/internal/api"
	"bunker.local/node/internal/rpc"
	"context"
	"errors"
	"fmt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"strings"
	"time"

	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

// followResult is what one look at one agent found.
type followResult struct {
	Name string `json:"name"`
	// current: nothing newer. built: a newer version is built and tested.
	// not_built: a newer version can't be built here. later: could not look.
	Result string `json:"result"`
	Update string `json:"update,omitempty"`
	Reason string `json:"reason,omitempty"`
}

func followCommand(p *product) *cobra.Command {
	var branch string
	var off, check bool
	cmd := &cobra.Command{Use: "follow NAME", GroupID: groupAgents,
		Short: "Build new versions of an agent's repository",
		Long: "For an agent deployed from a GitHub link. While the daemon runs, Bunker asks GitHub twice an hour for the newest commit of the branch. " +
			"It builds and tests a new one offline on this Mac, and bunker show then says so. " +
			"Nothing goes live by itself: you deploy the new version and sign it, as always. Following is off until you turn it on.",
		Example: "bunker follow prover\tFollow the main branch of its repository\n" +
			"bunker follow prover --branch release\tFollow another branch, or a tag\n" +
			"bunker follow prover --off\tStop following\n" +
			"bunker follow --check\tLook now, for every agent that follows",
		Args: func(_ *cobra.Command, args []string) error {
			if check && (len(args) != 0 || off || branch != "") {
				return errors.New("--check looks for every agent that follows. Use it alone: bunker follow --check")
			}
			if !check && len(args) != 1 {
				return errors.New("which agent? For example: bunker follow prover")
			}
			if off && branch != "" {
				return errors.New("choose one of --off and --branch")
			}
			return nil
		}}
	cmd.Flags().StringVar(&branch, "branch", "", "A branch or a tag (default: the repository's main branch)")
	cmd.Flags().BoolVar(&off, "off", false, "Stop following")
	cmd.Flags().BoolVar(&check, "check", false, "Look now, for every agent that follows")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		if check {
			return p.lookNow(cmd)
		}
		c, a, err := p.find(ctx, args[0])
		if err != nil {
			return err
		}
		if a.Source == "" {
			return errors.New(a.Name + " was deployed from a folder on this computer, so there is no repository to follow. Deploy it from a GitHub link")
		}
		follow := branch
		switch {
		case off:
			follow = ""
		case follow == "":
			follow = "HEAD"
		case !rpc.ValidAgentFollow(a.Source, follow, "", false):
			return errors.New("choose a branch or a tag with --branch. A branch with a slash in its name can't be followed")
		}
		if a, err = c.follow(ctx, a, follow); err != nil {
			return err
		}
		if p.json {
			return p.emit(cmd, viewAgents([]*pb.Agent{a}, time.Now())[0])
		}
		w := cmd.OutOrStdout()
		if off {
			fmt.Fprintln(w, a.Name+" no longer follows its repository.")
			return nil
		}
		repo, _, _ := strings.Cut(a.Source, "@")
		fmt.Fprintf(w, "%s follows %s of %s.\n", a.Name, followWords(follow), repo)
		fmt.Fprintln(w, p.look(w).soft("While the daemon runs, Bunker looks twice an hour, builds a new commit offline and shows it in bunker show. Nothing goes live without you."))
		return nil
	}
	return cmd
}

// lookNow asks the node for the same check it runs on its timer.
func (p *product) lookNow(cmd *cobra.Command) error {
	ctx := cmd.Context()
	c := p.control()
	if err := c.ensure(ctx); err != nil {
		return err
	}
	var report *pb.FollowReport
	var code codes.Code
	if err := c.call(ctx, func(ctx context.Context, client *api.Client) error {
		var e error
		report, e = client.CheckFollows(ctx, &pb.CheckFollowsRequest{Header: client.Header("")})
		code = status.Code(e)
		return e
	}); err != nil {
		switch code {
		case codes.Unimplemented:
			return errors.New("this node cannot check repositories. Start a matching version of bunkerd with --agents and the Mac build kit")
		case codes.ResourceExhausted:
			return errors.New("the node is checking another project. Try again in a moment")
		}
		return err
	}
	results := make([]followResult, 0, len(report.Results))
	for _, r := range report.Results {
		results = append(results, followResult{Name: r.Name, Result: r.Result, Update: r.Update, Reason: r.Reason})
	}
	if p.json {
		return p.emit(cmd, results)
	}
	w := cmd.OutOrStdout()
	l := p.look(w)
	if len(results) == 0 {
		fmt.Fprintln(w, "No agent follows a repository. Turn it on with: bunker follow NAME")
		return nil
	}
	for _, r := range results {
		commit := ""
		if _, rest, ok := strings.Cut(r.Update, "@"); ok {
			commit = "commit " + rest[:min(12, len(rest))]
		}
		switch r.Result {
		case "current":
			fmt.Fprintf(w, "%s  runs the newest commit\n", l.bold(r.Name))
		case "built":
			fmt.Fprintf(w, "%s  %s is built and tested. It is not live\n  %s\n", l.bold(r.Name), commit,
				l.soft("To go live: bunker retire "+r.Name+", then bunker deploy "+sourceLink(r.Update)))
		case "not_built":
			fmt.Fprintf(w, "%s  %s\n  %s\n", l.bold(r.Name), l.warn("▲ "+commit+" can't be built on this computer"), l.soft(r.Reason))
		default:
			fmt.Fprintf(w, "%s  %s\n  %s\n", l.bold(r.Name), l.warn("▲ couldn't look now"), l.soft(r.Reason))
		}
	}
	return nil
}
