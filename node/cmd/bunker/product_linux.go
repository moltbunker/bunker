package main

import (
	"errors"

	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func init() {
	deploySite = func(p *product) *cobra.Command { return linuxDeploy(p, true) }
	platformChecks = linuxChecks
	var pin [32]byte
	if decodePin(linuxDaemonPin, &pin) {
		startHint = "Start it with bunker daemon start"
		errNodeOffline = errors.New("the selected node is offline. Check --node or run bunker daemon start for your local node")
	}
	platformProduct = func(p *product) []*cobra.Command {
		return []*cobra.Command{linuxSetupCommand(p), linuxDaemonCommand(p), linuxDeployCommand(p), linuxResumeCommand(p), linuxKitCommand(p)}
	}
}

func linuxChecks(r *pb.DiagnosticsReply) []check {
	if !r.SandboxKnown {
		return []check{{"Sandbox", false, "the node program could not check its sandbox", ""}}
	}
	// An agent runs in the worker that the node program was built for.
	// Without it the node starts and hosts nothing.
	worker := check{"Worker", false, "the node's worker program is missing or is not the one it was built for",
		"Install this version's bunker-worker beside bunkerd, owned by the account that runs the node, with mode 0500."}
	if r.Worker {
		worker = check{Name: "Worker", OK: true, Text: "installed"}
	}
	limits := check{"Limits", false, "the node did not report control group delegation",
		"Run bunkerd sandbox in the same service as the node."}
	if r.DelegationKnown {
		limits.Text = "CPU, memory and process limits are unavailable in this service"
		limits.Fix = "Run the hosting node under its delegated systemd service with CPU, memory and process controllers."
		if r.Delegated {
			limits = check{Name: "Limits", OK: true, Text: "CPU, memory and process controllers ready"}
		}
	}
	switch {
	case r.Namespaces:
		return []check{{Name: "Sandbox", OK: true, Text: "this Linux lets the node isolate agents"}, worker, limits}
	case r.Apparmor:
		return []check{{"Sandbox", false, "this Linux blocks the isolation that agents run in",
			"Ask the administrator to review the AppArmor profile from bunkerd sandbox --profile for this node only."}, worker, limits}
	}
	return []check{{"Sandbox", false, "user namespaces are switched off on this Linux",
		"Agents can't be isolated without them. Ask the administrator to allow unprivileged user namespaces."}, worker, limits}
}
