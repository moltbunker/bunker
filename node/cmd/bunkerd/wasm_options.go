package main

import (
	"context"
	"errors"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
	"github.com/spf13/cobra"
)

var (
	errWasmProfile = errors.New("invalid WASM placement")
	errWasmReplica = errors.New("WASM replica unavailable")
	// This computer would run a worker without its sandbox, so it hosts none.
	errWasmSandbox = errors.New("worker sandbox unavailable")
)

type wasmSession interface {
	Stage(context.Context, *p2p.Host) error
	Drain()
	Close()
}

type wasmOptions struct {
	owner, pin, approval, seed, standby string
	managed                             bool
	open                                func(context.Context, context.Context, string, *peer.Identity, *storage.Store, *scheduler.Scheduler, *p2p.Config) (wasmSession, error)
	// Extra start time that the signed release needs. Nil means none.
	allowance func() time.Duration
}

// Only the provisioned Apple silicon daemon installs the implementation.
var configureWasm func(*wasmOptions)

func (o wasmOptions) enabled() bool {
	return o.owner != "" || o.pin != "" || o.approval != "" || o.seed != "" || o.standby != "" || o.managed
}
func (o *wasmOptions) flags(cmd *cobra.Command) {
	if configureWasm == nil {
		return
	}
	configureWasm(o)
	bind := func(name, usage string, dst *string) {
		cmd.Flags().Func("wasm-"+name, usage, func(value string) error {
			if value == "" || *dst != "" || len(value) > 1024 {
				return errWasmProfile
			}
			*dst = value
			return nil
		})
	}
	bind("owner", "Trusted WASM owner public key in lowercase hex", &o.owner)
	bind("release", "Approve this exact signed WASM release SHA-256 for the local slot", &o.pin)
	bind("approval", "Absolute path to the owner release approval hex file", &o.approval)
	cmd.Flags().BoolVar(&o.managed, "wasm-managed", false, "Drain the replica on supervisor pipe closure")
	bind("standby", "Signed activation file required to run an assigned spare", &o.standby)
	bind("seed", "Absolute path to the public component for slot 1 only. Other slots fetch over P2P", &o.seed)
}
