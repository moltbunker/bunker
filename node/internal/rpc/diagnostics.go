package rpc

import v1 "bunker.local/node/internal/rpc/controlv1"

func CheckDiagnosticsRequest(q *v1.DiagnosticsRequest) error {
	if q == nil || !validControlProof(q.Header) {
		return ErrControl
	}
	return nil
}

// These checks are descriptions of this host only. Probe results cannot carry
// executable paths, commands or raw error text.
func CheckDiagnosticsReply(r *v1.DiagnosticsReply) error {
	if r == nil || r.Generation == 0 || len(r.Profile) > 64 || !identifier.MatchString(r.Profile) ||
		len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) ||
		!r.MemoryKnown && r.MemoryFree != 0 || !r.DiskKnown && r.DiskFree != 0 ||
		r.MemoryFree > 1<<60 || r.DiskFree > 1<<63 ||
		r.Delegated && !r.DelegationKnown || r.DelegationKnown && !r.SandboxKnown {
		return ErrControl
	}
	switch r.Architecture {
	case "amd64", "arm64", "arm", "386", "ppc64", "ppc64le", "riscv64", "s390x", "loong64", "mips", "mipsle", "mips64", "mips64le":
	default:
		return ErrControl
	}
	switch r.System {
	case "darwin":
		if r.SandboxKnown || r.Namespaces || r.Apparmor || r.Worker || len(r.Recipes) > len(projectSources) {
			return ErrControl
		}
		seen := map[string]bool{}
		for _, recipe := range r.Recipes {
			if ProjectSource(recipe) == "" || seen[recipe] {
				return ErrControl
			}
			seen[recipe] = true
		}
	case "linux":
		if len(r.Recipes) != 0 || r.Signer || !r.SandboxKnown && (r.Namespaces || r.Apparmor || r.Worker) {
			return ErrControl
		}
	default:
		return ErrControl
	}
	return nil
}
