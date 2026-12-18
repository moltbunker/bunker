package main

import pb "bunker.local/node/internal/rpc/controlv1"

func init() { platformChecks = linuxChecks }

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
	switch {
	case r.Namespaces:
		return []check{{Name: "Sandbox", OK: true, Text: "this Linux lets the node isolate agents"}, worker}
	case r.Apparmor:
		return []check{{"Sandbox", false, "this Linux blocks the isolation that agents run in",
			"Ask the administrator to review the AppArmor profile from bunkerd sandbox --profile for this node only."}, worker}
	}
	return []check{{"Sandbox", false, "user namespaces are switched off on this Linux",
		"Agents can't be isolated without them. Ask the administrator to allow unprivileged user namespaces."}, worker}
}
