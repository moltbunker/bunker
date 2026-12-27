//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/creations"
	"bunker.local/node/internal/darwinacl"
	"bunker.local/node/internal/harness"
	"bunker.local/node/internal/profile"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Embedded by the local app packager after the two siblings are final.
var macHarnessDaemon, macHarnessOwner string
var errHarness = errors.New("local agent operation unavailable")
var errDecision = errors.New("owner decision required")

func init() {
	var p [32]byte
	if decodePin(macHarnessDaemon, &p) && decodePin(macHarnessOwner, &p) {
		platformBuildCommands = append(platformBuildCommands, harnessCommand)
	}
}

type macHarness struct {
	actor   string
	control agentControl
	start   func(context.Context) error
}

// Do not issue a CLI status request on behalf of a scoped actor. Only
// absence permits a verified boot. RunHarness authenticates the listener
// using the actor's own challenge, even if a socket was already present.
func startHarnessDaemon(ctx context.Context, dir, daemon, pin string) error {
	if !api.ControlSocketAbsent(dir) {
		return nil
	}
	_, err := launchNode(ctx, dir, daemon, pin, func() bool { return api.Reachable(dir) })
	return err
}

// CLI and MCP share this one call. The launcher can bootstrap the verified
// daemon, but never opens the job journal, vault, compiler or fleet.
func (a *macHarness) request(ctx context.Context, req harness.Request) harness.Result {
	unavailable := harness.Result{Version: 1, Operation: req.Operation, ID: req.ID, State: "denied", Phase: "input", Reason: "node_unavailable"}
	if req.Operation == "capabilities" {
		unavailable.Phase = "capabilities"
	}
	if ctx.Err() != nil || a.start(ctx) != nil {
		return unavailable
	}
	client, err := api.Dial(ctx, a.control.dir, a.actor)
	if err != nil {
		return unavailable
	}
	defer client.Close()
	q := &pb.HarnessRequest{Header: client.Header(""), Operation: req.Operation, OperationId: req.ID, Language: req.Language,
		Source: req.Source, Route: req.Route, Component: mustPinBytes(req.Component), Release: mustPinBytes(req.Release)}
	switch req.Operation {
	case "build":
		q.Expected = &req.Expected
		fallthrough
	case "test", "query":
		q.Input = &req.Input
	}
	out, err := client.RunHarness(ctx, q)
	if err != nil {
		switch {
		case errors.Is(err, api.ErrHarnessAuth):
			unavailable.Reason = "check_scope_or_upgrade_daemon"
		case status.Code(err) == codes.Unimplemented:
			unavailable.Reason = "upgrade_daemon"
		case req.Operation != "capabilities":
			unavailable.State, unavailable.Reason = "uncertain", "interrupted_check_status"
		}
		return unavailable
	}
	r := harness.Result{Version: 1, Operation: out.Operation, ID: out.OperationId, State: out.State, Phase: out.Phase, Reason: out.Reason,
		Languages: out.Languages, Scope: out.Scope, Language: out.Language, Route: out.Route, Expires: out.Expires, Observed: out.Observed,
		Reply: out.Reply, Running: out.Running, Active: out.Active, Attempts: int(out.Attempts),
		Component: hex.EncodeToString(out.Component), Receipt: hex.EncodeToString(out.Receipt), Source: hex.EncodeToString(out.Source),
		Release: hex.EncodeToString(out.Release), Activation: hex.EncodeToString(out.Activation), Provider: hex.EncodeToString(out.Provider),
		ReplyHash: hex.EncodeToString(out.ReplyHash)}
	if out.Serving != nil {
		n := int(*out.Serving)
		r.Serving = &n
	}
	return r
}

func harnessCommand() *cobra.Command {
	var actor string
	cmd := &cobra.Command{
		Use: "harness request|mcp", Short: "Serve a private coding-agent request or local stdio MCP session",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if actor != "codex" && actor != "claude-code" || os.Geteuid() == 0 || os.Getuid() != os.Geteuid() {
				return errHarness
			}
			// Never honor HOME, PATH, cwd, or model-supplied executable,
			// source, vault or profile paths. The operating system user
			// authenticates the request. Actor selects a scoped proof key.
			account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
			if err != nil || !filepath.IsAbs(account.HomeDir) {
				return errHarness
			}
			exe, err := os.Executable()
			if err != nil || filepath.Base(exe) != "bunker" {
				return errHarness
			}
			daemon, dir := filepath.Join(filepath.Dir(exe), "bunkerd"), profile.DefaultDir(account.HomeDir)
			a := macHarness{actor: actor,
				control: agentControl{dir},
				start: func(ctx context.Context) error {
					return startHarnessDaemon(ctx, dir, daemon, macHarnessDaemon)
				}}
			in, out, ctx := cmd.InOrStdin(), cmd.OutOrStdout(), cmd.Context()
			switch args[0] {
			case "mcp":
				return harness.Serve(creations.WithHome(ctx, account.HomeDir), in, out, a.request, creationsTools(actor)...)
			case "request":
				readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				if file, ok := in.(*os.File); ok {
					in = controlStdin{readCtx, file}
				}
				data, err := io.ReadAll(io.LimitReader(in, harness.MaxRequest+1))
				req, ok := harness.Parse(data, "")
				if err != nil || !ok {
					return json.NewEncoder(out).Encode(harness.Result{Version: 1, State: "denied", Phase: "input", Reason: "invalid_request"})
				}
				return json.NewEncoder(out).Encode(a.request(ctx, req))
			default:
				return errHarness
			}
		},
	}
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errHarness })
	bindUniqueString(cmd, "actor", "Trusted launcher namespace (codex or claude-code)", &actor)
	return cmd
}

func harnessPinned(ctx context.Context, path, pin string) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW_ANY|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky|0122) != 0100 || before.Size() <= 0 || before.Size() > 128<<20 || !darwinacl.Empty(f) {
		return false
	}
	st := before.Sys().(*syscall.Stat_t)
	if st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return false
	}
	h := sha256.New()
	n, err := io.CopyN(h, f, before.Size())
	if err != nil || n != before.Size() || !bytes.Equal(h.Sum(nil), mustPinBytes(pin)) {
		return false
	}
	after, err := os.Lstat(path)
	return ctx.Err() == nil && err == nil && os.SameFile(before, after) && st.Ctimespec == after.Sys().(*syscall.Stat_t).Ctimespec
}

func mustPinBytes(s string) []byte {
	var p [32]byte
	if !decodePin(s, &p) {
		return nil
	}
	return p[:]
}
