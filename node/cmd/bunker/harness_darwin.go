//go:build darwin && arm64 && cgo && builder_vm

package main

/*
#cgo LDFLAGS: -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>

// No shell, browser or model-controlled formatting. A missing Aqua session,
// a timeout and the default action all deny the request.
static int consentForAgent(const char *text) {
    CFStringRef message=CFStringCreateWithCString(NULL,text,kCFStringEncodingUTF8);
    if (!message) return 0;
    CFOptionFlags answer=kCFUserNotificationCancelResponse;
    SInt32 status=CFUserNotificationDisplayAlert(90,kCFUserNotificationCautionAlertLevel,
        NULL,NULL,NULL,CFSTR("Bunker • Local agent request"),message,
        CFSTR("Cancel"),CFSTR("Approve"),NULL,&answer);
    CFRelease(message);
    return status==0 && answer==kCFUserNotificationAlternateResponse;
}
*/
import "C"

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"bunker.local/node/internal/darwinacl"
	"bunker.local/node/internal/harness"
	"bunker.local/node/internal/profile"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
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

func harnessConsent(detail string) bool {
	msg := C.CString(detail)
	defer C.free(unsafe.Pointer(msg))
	return C.consentForAgent(msg) == 1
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
			// authenticates the request. Actor is a local namespace only.
			account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
			if err != nil || !filepath.IsAbs(account.HomeDir) {
				return errHarness
			}
			exe, err := os.Executable()
			if err != nil || filepath.Base(exe) != "bunker" {
				return errHarness
			}
			daemon, dir := filepath.Join(filepath.Dir(exe), "bunkerd"), profile.DefaultDir(account.HomeDir)
			a := macHarness{actor: actor, root: filepath.Join(account.HomeDir, ".bunker-harness", actor),
				control: agentControl{dir},
				start: func(ctx context.Context) error {
					_, err := startNode(ctx, dir, daemon, macHarnessDaemon)
					return err
				},
				consent: harnessConsent}
			in, out, ctx := cmd.InOrStdin(), cmd.OutOrStdout(), cmd.Context()
			switch args[0] {
			case "mcp":
				return harness.Serve(ctx, in, out, a.request)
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

func harnessHash(s string) string { return buildHex(sha256.Sum256([]byte(s))) }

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
