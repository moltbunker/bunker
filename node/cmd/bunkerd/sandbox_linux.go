package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"bunker.local/node/internal/api"
	v1 "bunker.local/node/internal/rpc/controlv1"
	worker "bunker.local/node/internal/runtime"
	"github.com/spf13/cobra"
)

var errSandbox = errors.New("sandbox check unavailable")

// sandboxReport is what this Linux allows the node program, as found by
// trying it. Delegated holds only for the service the command ran in.
type sandboxReport struct {
	Namespaces bool `json:"namespaces"`
	// AppArmor restricts user namespaces to programs a profile names.
	AppArmor  bool `json:"apparmor"`
	Delegated bool `json:"delegated"`
	// The worker this program was linked for is installed beside it, for
	// the account that asked.
	Worker bool `json:"worker"`
}

func platformCommands() []*cobra.Command {
	var profile bool
	cmd := &cobra.Command{
		Use: "sandbox", Short: "Check that this Linux lets the node isolate agents",
		Long: "Try the user namespace that every agent's worker starts in and report the result as JSON. " +
			"With --profile, print the AppArmor profile that allows it for this program and nothing else.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if profile {
				exe, err := os.Executable()
				if err != nil {
					return errSandbox
				}
				if exe, err = filepath.EvalSymlinks(exe); err != nil {
					return errSandbox
				}
				text, err := worker.AppArmorProfile(exe)
				if err != nil {
					return errSandbox
				}
				_, err = fmt.Fprint(cmd.OutOrStdout(), text)
				return err
			}
			report, err := checkSandbox(cmd.Context())
			if err != nil {
				return err
			}
			report.Delegated = worker.CheckDelegation() == nil
			return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
		},
	}
	cmd.Flags().BoolVar(&profile, "profile", false, "Print the AppArmor profile for this program instead of checking")
	return []*cobra.Command{cmd}
}

func checkSandbox(ctx context.Context) (sandboxReport, error) {
	restricted, _ := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	err := worker.CheckNamespaces(ctx)
	if err != nil && !errors.Is(err, worker.ErrNamespaces) {
		return sandboxReport{}, errSandbox
	}
	return sandboxReport{
		Namespaces: err == nil, AppArmor: strings.TrimSpace(string(restricted)) == "1",
		Worker: wasmWorkerInstalled(),
	}, nil
}

func platformDiagnostics(ctx context.Context, _ api.Builder, r *v1.DiagnosticsReply) {
	report, err := checkSandbox(ctx)
	if err != nil {
		return
	}
	r.SandboxKnown = true
	r.Namespaces, r.Apparmor, r.Worker = report.Namespaces, report.AppArmor, report.Worker
}
