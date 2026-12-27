package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"bunker.local/node/internal/creations"
	"github.com/spf13/cobra"
)

func createCommand(p *product) *cobra.Command {
	root := &cobra.Command{Use: "create", GroupID: groupAgents, Short: "Start an agent, website or token draft", Args: noArgs,
		Long:    "Choose an item in the terminal or use a command below. Saving a token draft, creating a project or packing a website leaves it local.",
		Example: "bunker create\tOpen the interactive Creations menu",
		RunE: func(cmd *cobra.Command, args []string) error {
			in, iok := cmd.InOrStdin().(*os.File)
			out, ook := cmd.ErrOrStderr().(*os.File)
			if p.json || !iok || !ook || !isTerminal(in) || !isTerminal(out) {
				return cmd.Help()
			}
			return createMenu(cmd, p, in, out)
		}}
	agent := newCommand(p)
	agent.Use = "agent NAME"
	agent.Example = "bunker create agent pulsar --lang rust\tStart a Rust project"
	agent.GroupID = ""
	root.AddCommand(agent)
	if websiteProduct != nil {
		site := websiteProduct(p)
		pack, _, err := site.Find([]string{"pack"})
		if err == nil && pack != site {
			site.RemoveCommand(pack)
			pack.Use = "website FOLDER --out PACKAGE"
			pack.Example = "bunker create website ./dist --out ./atlas\tPackage the site for preview"
			root.AddCommand(pack)
		}
	}
	req := creations.Request{Version: 1, Action: "prepare"}
	token := &cobra.Command{Use: "token", Short: "Prepare a local token draft for wallet review", Long: "Choose a public name and symbol. The optional agent label stays out of review links. Use creations launch for Base Sepolia V3. A draft never authorizes issuance.", Args: noArgs,
		Example: "bunker create token --agent pulsar --name \"Pulsar Scout\" --symbol PULS --category Research\tPrepare public details",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if req.Name == "" || req.Symbol == "" {
				return errors.New("choose public values for both --name and --symbol")
			}
			return runCreation(cmd, p, req, "")
		}}
	bindUniqueString(token, "agent", "Local agent label to keep with the draft", &req.Agent)
	bindUniqueString(token, "name", "Public token name, up to 48 bytes", &req.Name)
	bindUniqueString(token, "symbol", "2–10 uppercase letters or digits", &req.Symbol)
	bindUniqueString(token, "description", "Public description, up to 1000 bytes", &req.Description)
	bindUniqueString(token, "category", "Research, Development, Creative, Monitoring or Other", &req.Category)
	root.AddCommand(token)
	return root
}

func creationsCommand(p *product) *cobra.Command {
	root := &cobra.Command{Use: "creations", GroupID: groupAgents, Short: "Review drafts, tokens, earnings and activity", Args: noArgs,
		Example: "bunker creations drafts\tList local drafts",
		Long:    "Save drafts offline. Use launch and launch-status with a configured Base Sepolia V3 Launcher. Local markets and fees use chain 31337. Wallet decisions stay in the browser."}
	root.RunE = func(cmd *cobra.Command, _ []string) error {
		return runCreation(cmd, p, creations.Request{Version: 1, Action: "drafts"}, "")
	}
	for _, item := range []struct{ action, summary string }{
		{"launch", "Review a direct Base Sepolia token launch"}, {"launch_status", "Find the token in recent or finalized Base Sepolia markets"},
		{"drafts", "Show saved token drafts"}, {"resume", "Review a saved draft in the browser"}, {"discard", "Remove one local draft"},
		{"list", "Show tokens issued by a wallet"}, {"earnings", "Check exact creator fees in BUNKER"},
		{"activity", "Show the latest 100 public wallet events"}, {"claim", "Review a fee claim in the browser"},
	} {
		req := creations.Request{Version: 1, Action: item.action}
		var actor string
		cmd := &cobra.Command{Use: item.action, Short: item.summary, Args: noArgs}
		example := "bunker creations " + item.action
		switch item.action {
		case "launch", "launch_status":
			if item.action == "launch_status" {
				cmd.Use = "launch-status"
				example = "bunker creations launch-status"
			}
			cmd.Use += " ID"
			cmd.Args = cobra.ExactArgs(1)
			example += " DRAFT_ID --account ADDRESS"
			bindUniqueString(cmd, "account", "Intended Base Sepolia issuer address", &req.Account)
			bindUniqueString(cmd, "actor", "Read local, codex, claude-code or mcp drafts", &actor)
		case "drafts", "resume", "discard":
			bindUniqueString(cmd, "actor", "Read local, codex, claude-code or mcp drafts", &actor)
			if item.action != "drafts" {
				example += " DRAFT_ID"
				cmd.Use += " ID"
				cmd.Args = cobra.ExactArgs(1)
			}
		default:
			example += " --account ADDRESS"
			bindUniqueString(cmd, "account", "Public creator wallet address", &req.Account)
			if item.action == "claim" {
				example += " --pool POOL_ID"
				bindUniqueString(cmd, "pool", "Pool ID from earnings", &req.PoolID)
			}
		}
		cmd.Example = example + "\t" + item.summary
		cmd.RunE = func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				req.ID = args[0]
			}
			if item.action == "discard" {
				ok, err := p.confirm(cmd, "Remove this saved draft from this computer?")
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("kept the draft")
				}
			}
			if actor == "local" {
				actor = ""
			}
			return runCreation(cmd, p, req, actor)
		}
		root.AddCommand(cmd)
	}
	var origin, pin string
	profile := &cobra.Command{Use: "launcher", Short: "Show or pin the reviewed Base Sepolia V3 Launcher", Args: noArgs,
		Example: "bunker creations launcher\tShow the configured Base Sepolia origin and deployment",
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("origin") || cmd.Flags().Changed("deployment") {
				ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
				defer cancel()
				if err := creations.SetLauncher(ctx, origin, pin); err != nil {
					return err
				}
			}
			return runCreation(cmd, p, creations.Request{Version: 1, Action: "launcher"}, "")
		}}
	bindUniqueString(profile, "origin", "Independently verified HTTPS origin, without a path", &origin)
	bindUniqueString(profile, "deployment", "Reviewed deployment digest, lowercase 0x hex", &pin)
	root.AddCommand(profile)
	root.AddCommand(&cobra.Command{Use: "request", Short: "Read a single Creations v1 JSON request on stdin", Args: noArgs,
		Example: "printf '%s' '{\"version\":1,\"action\":\"drafts\"}' | bunker creations request\tList local drafts as JSON",
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := creations.Decode(cmd.InOrStdin())
			if err != nil {
				return err
			}
			if r.Action == "discard" && !p.yes {
				return errors.New("confirm draft removal with creations discard ID")
			}
			return runCreation(cmd, p, r, "")
		}}, creationsMCPCommand())
	return root
}

func runCreation(cmd *cobra.Command, p *product, req creations.Request, actor string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
	defer cancel()
	result, err := creations.Run(creations.WithActor(ctx, actor), req)
	if err != nil {
		return err
	}
	w := cmd.OutOrStdout()
	if p.json || cmd.Name() == "request" {
		return json.NewEncoder(w).Encode(result)
	}
	printCreation(w, p.look(w), result)
	return nil
}

func printCreation(w io.Writer, l look, r creations.Result) {
	switch r.Action {
	case "launcher":
		fmt.Fprintf(w, "Base Sepolia V3   chain %d\n%s\nDeployment  %s\n", r.ChainID, r.Origin, r.Deployment)
	case "launch", "launch_status":
		fmt.Fprintf(w, "%s  %s   Base Sepolia V3   chain %d\nIssuer  %s\nAgent   %s\nDeployment  %s\n", r.Drafts[0].Symbol, r.Drafts[0].Name, r.ChainID, r.Account, r.AgentID, r.Deployment)
		if r.Action == "launch" {
			fmt.Fprintln(w, "Review the token name, symbol, issuer and fees before confirming in your wallet. No transaction has been sent.")
			fmt.Fprintln(w, r.ReviewURL)
		} else {
			fmt.Fprintln(w, "Market status ", r.Status)
			if r.Token != "" {
				fmt.Fprintf(w, "Token  %s\nPool   %s\n", r.Token, r.PoolID)
			}
			if r.Status != "finalized" {
				fmt.Fprintln(w, "Check the wallet receipt before retrying. Recent results may change.")
			}
		}
		return
	case "discard":
		fmt.Fprintln(w, "Removed the local draft.")
	case "drafts", "prepare", "resume":
		if len(r.Drafts) == 0 {
			fmt.Fprintln(w, "No drafts yet. Use bunker create token to start one.")
		}
		for _, d := range r.Drafts {
			fmt.Fprintf(w, "%s  %s  %s  %s\n", l.bold(d.Symbol), d.Name, d.Category, d.ID)
			if d.Agent != "" {
				fmt.Fprintln(w, "  Local agent", d.Agent)
			}
			if r.Action != "drafts" && d.Description != "" {
				fmt.Fprintln(w, "  "+d.Description)
			}
		}
		if r.Action == "prepare" || r.Action == "resume" {
			fmt.Fprintln(w, "Local draft. For Base Sepolia V3, use bunker creations launch ID --account ADDRESS.")
		}
	case "activity":
		if len(r.Events) == 0 {
			fmt.Fprintln(w, "No public wallet activity.")
		}
		for _, e := range r.Events {
			fmt.Fprintf(w, "%s  %s  block %d  %s\n", time.Unix(e.Time, 0).UTC().Format(time.RFC3339), e.Kind, e.Block, e.Hash)
		}
	default:
		if len(r.Markets) == 0 {
			fmt.Fprintln(w, "This wallet has no tokens on the local chain.")
		}
		for _, m := range r.Markets {
			fmt.Fprintf(w, "%s  %s  %s\n  Pool  %s\n", l.bold(m.Symbol), m.Name, m.Token, m.PoolID)
			fmt.Fprintf(w, "  BUNKER  %s earned   %s claimed   %s claimable\n", m.Earned, m.Claimed, m.Claimable)
		}
	}
	if r.ReviewURL != "" {
		fmt.Fprintln(w, "Review in the local Launcher. No transaction has been sent.")
		fmt.Fprintln(w, r.ReviewURL)
	}
}
