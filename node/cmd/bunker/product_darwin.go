//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
)

func macProduct(p *product) []*cobra.Command {
	return []*cobra.Command{deployCommand(p), resumeCommand(p), followCommand(p), kitCommand(p), setupCommand(p), daemonCommand(p)}
}

func macChecks(r *pb.DiagnosticsReply) (out []check) {
	if r.Signer {
		out = append(out, check{Name: "Programs", OK: true, Text: "the node verified its signer"})
	} else {
		out = append(out, check{"Programs", false, "the signer is missing or changed", "Install the app again."})
	}
	if len(r.Recipes) > 0 {
		return append(out, check{Name: "Build kit", OK: true, Text: "ready for " + strings.Join(r.Recipes, ", ")})
	}
	return append(out, check{"Build kit", false, "missing, so this Mac can't build agents", "Install the app again."})
}

func setupCommand(p *product) *cobra.Command {
	return &cobra.Command{Use: "setup", GroupID: groupComputer, Args: noArgs,
		Short:   "Get this computer ready",
		Long:    "Starts the daemon and makes your owner keys if this Mac has none yet. A window asks you to choose a passphrase for them. The keys stay on this Mac.",
		Example: "bunker setup\tStart here",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			w := cmd.OutOrStdout()
			l := p.look(w)
			if !p.json {
				head := l.logo(logoLarge, false)
				if head == nil {
					head = l.plainLogo()
				}
				fmt.Fprintf(w, "%s\n\n%s\n%s\n\n", strings.Join(head, "\n"), l.bold("Welcome to MoltBunker."), l.soft("Let's get this Mac ready."))
			}
			daemon, err := bundledTool("bunkerd")
			if err != nil {
				return err
			}
			if _, err := startNode(ctx, p.control().dir, daemon, macHarnessDaemon); err != nil {
				return err
			}
			if !p.json {
				fmt.Fprintln(w, "  ● The daemon is running.")
			}
			owner, err := p.control().openOwner(ctx, pb.OpenOwnerRequest_ACTION_SETUP, "")
			if err != nil {
				return err
			}
			if p.json {
				return p.emit(cmd, map[string]string{"daemon": "on", "owner": buildHex(owner)})
			}
			fmt.Fprintln(w, "  ● Your keys are on this Mac. They never leave it.")
			fmt.Fprintln(w, "\n"+l.soft("Next: ")+l.command("bunker new my-agent")+l.soft(", then ")+l.command("bunker deploy ./my-agent"))
			return nil
		}}
}

// size writes bytes the short way: 512 MB, 1 GB, 2.9 KB.
func size(n int) string {
	for _, u := range []struct {
		bytes int
		name  string
	}{{1 << 30, "GB"}, {1 << 20, "MB"}, {1 << 10, "KB"}} {
		if n >= u.bytes {
			return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/float64(u.bytes)), ".0") + " " + u.name
		}
	}
	return fmt.Sprintf("%d bytes", n)
}

func deploymentSigning(planOnly, prepareOnly bool) string {
	switch {
	case planOnly:
		return "Preview only. No signatures requested."
	case prepareOnly:
		return "Save an unsigned release for later review with bunker resume."
	default:
		return "Sign the release, then sign activation when all three clones are ready."
	}
}

func deployCommand(p *product) *cobra.Command {
	var name, vault, input, tier, buildID string
	var days, minutes uint32
	var here, nodes, planOnly, prepareOnly, follow bool
	cmd := &cobra.Command{Use: "deploy FOLDER or LINK", GroupID: groupAgents,
		Short: "Put an agent on three clones",
		Long: "Builds and tests the agent on this computer and shows what it can do. " +
			"Sign the release to start the clones. Sign activation separately to go live. " +
			"The expiry stays fixed. The agent stops when it is over, and bunker stop ends it sooner. " +
			"Local clones cost nothing. With --nodes, check the hosting terms before funding a draft.\n\n" +
			"A link to a public GitHub repository works like a folder. Bunker reads " + projectFile + " and the one source file of one exact commit, " +
			"runs nothing from the repository and builds offline as always.",
		Example: "bunker deploy ./prover\tBuild it, test it and run it for 30 days\n" +
			"bunker deploy ./prover --tier standard --days 90\tMore memory, for longer\n" +
			"bunker deploy ./prover --plan\tShow everything, deploy nothing\n" +
			"bunker deploy ./prover --prepare-only\tSave an unsigned release for later review\n" +
			"bunker deploy https://github.com/OWNER/REPO\tFrom a public repository, at its newest commit\n" +
			"bunker deploy https://github.com/OWNER/REPO/tree/v1.2/agents/prover\tOne tag or branch, one folder\n" +
			"bunker deploy https://github.com/OWNER/REPO --follow\tAlso build new commits, and ask before they go live",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 {
				return errors.New("which agent? Add its folder or a GitHub link. For example: bunker deploy ./prover")
			}
			return nil
		}}
	bindUniqueString(cmd, "build-id", "Stable request ID to reattach to this build, including the original repository commit", &buildID)
	cmd.Flags().StringVar(&tier, "tier", "minimal", "minimal (512 MB of memory), standard (1 GB) or performance (4 GB)")
	cmd.Flags().Uint32Var(&days, "days", 30, "How long to reserve runtime, up to 366 days")
	cmd.Flags().Uint32Var(&minutes, "minutes", 0, "A short trial instead of days")
	cmd.Flags().StringVar(&name, "name", "", "Another name for the agent (default: the one in "+projectFile+")")
	cmd.Flags().BoolVar(&here, "here", false, "Use only this computer (default)")
	cmd.Flags().BoolVar(&nodes, "nodes", false, "Put each clone on its own hosting node. Needs a node started with a list of them")
	cmd.Flags().BoolVar(&prepareOnly, "prepare-only", false, "Save an unsigned release for review in the app or with bunker resume")
	cmd.Flags().BoolVar(&planOnly, "plan", false, "Show everything, deploy nothing")
	cmd.Flags().BoolVar(&follow, "follow", false, "For a link: build new commits of its branch too. Nothing goes live without you")
	cmd.Flags().StringVar(&vault, "vault", "", "Your encrypted owner vault (default: ~/.bunker-owner/owner.vault)")
	cmd.Flags().StringVar(&input, "input", "", "The test input of a finished build folder")
	_ = cmd.Flags().MarkHidden("vault")
	_ = cmd.Flags().MarkHidden("input")
	_ = cmd.Flags().MarkHidden("minutes")
	cmd.MarkFlagsMutuallyExclusive("prepare-only", "plan")
	cmd.MarkFlagsMutuallyExclusive("prepare-only", "follow")
	cmd.MarkFlagsMutuallyExclusive("days", "minutes")
	cmd.MarkFlagsMutuallyExclusive("here", "nodes")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		say := func(text string) { p.say(cmd, text) }
		// A script reads the result on standard output, so the review goes
		// beside the progress.
		w := cmd.OutOrStdout()
		if p.json {
			w = cmd.ErrOrStderr()
		}
		l := p.look(w)
		options, err := deploymentOptions(cmd, "deploy", tier, days, minutes)
		if err != nil {
			return err
		}
		if len(input) > 1024 {
			return errors.New("use at most 1 KiB of test input")
		}
		var folder, source, branch string
		var result *pb.ProjectBuildReply
		c := p.control()
		if err := c.ensure(ctx); err != nil {
			return err
		}
		terms, err := c.deploymentTerms(ctx, options)
		if err != nil {
			return err
		}
		seconds, memory := uint64(terms.Seconds), terms.MemoryBytes
		price, hours := "", 0
		if terms.LocalEvm && !nodes {
			return errors.New("this payment profile requires --nodes")
		}
		if nodes {
			hours = hostingHours(terms)
			price, err = hostingCost(terms, hours)
			if err != nil {
				return err
			}
			if terms.LocalEvm {
				if follow {
					return errors.New("paid deployments require separate review for each release. Omit --follow")
				}
				prepareOnly = true
			}
		}
		if buildID == "" {
			buildID = rand.Text()
		}
		say("Build ID " + buildID)
		if isLink(args[0]) {
			say("Asking the daemon to read and test the public GitHub project…")
			fetched, err := c.buildGitHub(ctx, args[0], follow, buildID)
			if err != nil {
				return err
			}
			result, source, branch = fetched.Project, fetched.Source, fetched.Branch
			folder = result.Directory
		} else if follow {
			return errors.New("--follow is for an agent deployed from a GitHub link")
		} else {
			var err error
			if folder, err = filepath.Abs(args[0]); err == nil {
				folder, err = filepath.EvalSymlinks(folder)
			}
			if errors.Is(err, os.ErrNotExist) {
				return errors.New("there is no folder at that path. Make an agent with: bunker new NAME")
			}
			if err != nil {
				return errors.New("cannot open that folder")
			}
			say("Asking the daemon to check the project and build it if needed…")
			if result, err = c.buildProject(ctx, folder, buildID); err != nil {
				return err
			}
		}
		build := result.Directory
		if build != folder || source != "" {
			input = result.Input
			if name == "" {
				name = result.Name
			}
		}
		if name == "" {
			name = strings.ToLower(filepath.Base(folder))
		}
		if !rpc.ValidAgentName(name) {
			return errors.New("choose a name with --name, using lowercase letters, digits and dashes")
		}
		d, receipt, err := p.control().reviewBuild(ctx, build, input)
		if err != nil {
			return err
		}
		d.name, d.seconds, d.memory, d.request, d.source, d.nodes = name, terms.Seconds, memory, rand.Text(), source, nodes
		row := func(label, text string) { fmt.Fprintf(w, "  %s%s\n", l.soft(pad(label, 12)), text) }
		if source != "" {
			row("From", describeSource(source))
		}
		row("Built here", size(d.size)+", the same bytes twice")
		row("Tested", "1 question, answered as expected")
		if nodes {
			row("Clones", "3, each on its own node. A fourth node keeps the spares")
		} else {
			row("Clones", "3, on this Mac")
		}
		row("Runtime", span(time.Duration(seconds)*time.Second))
		row("Signing", deploymentSigning(planOnly, prepareOnly))
		row("It can", "answer public questions, with up to "+size(int(memory))+" of memory")
		row("It can't", "use the internet, read your files or keep data")
		if nodes {
			row("You pay", price)
		} else {
			row("You pay", "nothing. It runs on this Mac")
		}
		if follow {
			row("Follows", followWords(branch)+" on GitHub. New commits are built, and go live only when you deploy them")
		}
		if planOnly {
			if p.json {
				return p.emit(cmd, struct {
					Name      string `json:"name"`
					Component string `json:"component_sha256"`
					Bytes     int    `json:"program_bytes"`
					Tier      string `json:"tier"`
					Memory    uint64 `json:"memory_bytes"`
					Minutes   uint64 `json:"minutes"`
					Seconds   uint64 `json:"runtime_seconds"`
					Clones    int    `json:"clones"`
					Deployed  bool   `json:"deployed"`
					Source    string `json:"source,omitempty"`
					Hosting   string `json:"hosting,omitempty"`
				}{name, buildHex(d.component), d.size, terms.Tier, memory, seconds / 60, seconds, 3, false, source, price})
			}
			fmt.Fprintln(w, "\nNothing was deployed. "+l.soft("Run it again without --plan to deploy."))
			return nil
		}
		fmt.Fprintln(w)
		a, err := launchAgent(ctx, p.control(), d, receipt, vault, prepareOnly, say)
		if err != nil {
			return err
		}
		if nodes && terms.LocalEvm {
			fmt.Fprintln(w, hostingHint(terms, fmt.Sprintf("%x", a.Id), fmt.Sprintf("%x", a.Release), hours))
		}
		if prepareOnly && !p.json {
			fmt.Fprintf(w, "Saved unsigned release for %s. Review it in Bunker or run bunker resume %x", a.Name, a.Id)
			if vault != "" {
				fmt.Fprint(w, " --vault <path to owner.vault>")
			}
			fmt.Fprintln(w)
			return nil
		}
		if follow {
			if a, err = p.control().follow(ctx, a, branch); err != nil {
				return fmt.Errorf("%s is alive, but following its repository could not be turned on: %w. Try: bunker follow %s", name, err, name)
			}
		}
		if p.json {
			return p.emit(cmd, viewAgents([]*pb.Agent{a}, time.Now())[0])
		}
		fmt.Fprintln(w, "  Signed on this Mac.")
		for _, c := range a.Clones {
			words, ok := cloneWords(c)
			line := "● " + pad(fmt.Sprintf("Clone %d", c.Slot), 10) + words
			if !ok {
				line = l.warn("▲ " + pad(fmt.Sprintf("Clone %d", c.Slot), 10) + words)
			}
			fmt.Fprintln(w, "  "+line)
		}
		fmt.Fprintf(w, "\n%s %d of %d clones alive. It answered its test.\n\n", l.bold(name+" is alive."), aliveClones(a), len(a.Clones))
		fmt.Fprintln(w, l.soft("Next: ")+l.command("bunker show "+name)+l.soft(" or ")+l.command("bunker ask "+name+" \"hello\""))
		return nil
	}
	return cmd
}
