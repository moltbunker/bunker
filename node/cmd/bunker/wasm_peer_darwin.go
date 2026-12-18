//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var errWasmPeer = errors.New("expected a stopped invited reader, signed approval and exact release pins")

func wasmPeerCommand(prepare bool) *cobra.Command {
	var dir, owner, pin, activation, signedActivation, route, input, reach, issuer, list string
	var public, stdin bool
	var slot uint
	cmd := &cobra.Command{Use: "query RELEASE.hex", Short: "Query a signed WASM release with automatic replica fallback", Args: cobra.ExactArgs(1)}
	if prepare {
		cmd.Use = "prepare RELEASE.hex"
		cmd.Short = "Collect three signed readiness and retention claims for owner activation"
	} else {
		bindUniqueString(cmd, "activation", "Reviewed activation digest", &activation)
		bindUniqueString(cmd, "activation-approval", "Signed owner activation file", &signedActivation)
		bindUniqueString(cmd, "route", "Signed route to query", &route)
		cmd.Flags().StringVar(&input, "input", "", "Public request text")
		cmd.Flags().BoolVar(&stdin, "stdin", false, "Read public request bytes from stdin")
		cmd.Flags().UintVar(&slot, "slot", 0, "Require a particular slot (1-3), including its signed spare, default tries all")
	}
	wasmConsent(cmd, &public)
	bindUniqueString(cmd, "profile", "Absolute path of a stopped dedicated reader profile", &dir)
	bindUniqueString(cmd, "owner", "Trusted owner public key", &owner)
	bindUniqueString(cmd, "release", "Trusted release SHA-256", &pin)
	cmd.Flags().StringVar(&reach, "reach", "", "How far the providers may be: local (this computer, the default) or network (other computers)")
	cmd.Flags().StringVar(&issuer, "meeting-issuer", "", "Independently pinned key that signs the meeting point list, in lowercase hex (needs --reach network)")
	cmd.Flags().StringVar(&list, "meeting-points", "", "Absolute path of a signed meeting point list to adopt if it is newer than the one this profile keeps")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		var key, digest [32]byte
		if !public || !filepath.IsAbs(dir) || !decodePin(owner, &key) || !decodePin(pin, &digest) || slot > 3 ||
			(reach != "" && reach != "local" && reach != "network") || (issuer+list != "" && reach != "network") {
			return errWasmPeer
		}
		path, err := filepath.Abs(args[0])
		if err != nil {
			return errWasmPeer
		}
		signed, err := wasmapp.ReadApproval(path, wasmapp.MaxReleaseBytes)
		if err != nil {
			return errWasmPeer
		}
		q := &pb.WasmReaderRequest{
			Header: &pb.Header{}, Action: "prepare", Public: public, Owner: key[:], Release: digest[:], SignedRelease: signed,
			Network: reach == "network", Slot: uint32(slot),
		}
		if issuer != "" {
			if q.MeetingIssuer = mustPinBytes(issuer); len(q.MeetingIssuer) != 32 {
				return errWasmPeer
			}
		}
		if list != "" {
			q.MeetingPoints, err = readerMeetingFile(list)
			if err != nil {
				return err
			}
		}
		if !prepare {
			q.Action = "query"
			q.Activation = mustPinBytes(activation)
			path, err = filepath.Abs(signedActivation)
			if err != nil || len(q.Activation) != 32 || len(input) > 256<<10 || stdin && cmd.Flags().Changed("input") {
				return errWasmPeer
			}
			q.SignedActivation, err = wasmapp.ReadApproval(path, wasmapp.MaxActivationBytes)
			if err != nil {
				return errors.New("invalid or expired activation")
			}
			q.Route, q.Input = route, []byte(input)
			if stdin {
				q.Input, err = readWasmInput(cmd.InOrStdin(), 256<<10)
				if err != nil {
					return err
				}
			}
		}
		if rpc.CheckWasmReaderRequest(q) != nil {
			return errWasmPeer
		}
		r, err := launchWasmReader(cmd.Context(), dir, q)
		if err != nil {
			return err
		}
		return writeReaderResult(cmd, r)
	}
	return cmd
}

// Only the selected public file bytes go over the socket. The daemon
// verifies the offer and enforces the reader's existing list generation.
func readerMeetingFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errWasmPeer
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, errWasmPeer
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > rpc.MaxReaderMeeting {
		return nil, errWasmPeer
	}
	raw, err := readWasmInput(f, rpc.MaxReaderMeeting)
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, errWasmPeer
	}
	return raw, nil
}

// A regular node would change the stopped reader's boot generation. The
// pinned sibling creates its own one-call endpoint while holding the lock.
func launchWasmReader(parent context.Context, dir string, q *pb.WasmReaderRequest) (*pb.WasmReaderReply, error) {
	if dir == "/" || dir != filepath.Clean(dir) || !filepath.IsAbs(dir) {
		return nil, errWasmPeer
	}
	daemon, err := bundledTool("bunkerd")
	if err != nil || !harnessPinned(parent, daemon, macHarnessDaemon) {
		return nil, errors.New("the matching reader daemon is unavailable")
	}
	ctx, cancel := context.WithTimeout(parent, 100*time.Second)
	defer cancel()
	process := exec.CommandContext(ctx, daemon, "reader-control", "--profile", dir)
	process.Dir, process.Env = "/", []string{}
	process.Cancel = func() error { return process.Process.Signal(os.Interrupt) }
	process.WaitDelay = 4 * time.Second
	pipe, err := process.StdoutPipe()
	if err != nil {
		return nil, errWasmPeer
	}
	if process.Start() != nil {
		pipe.Close()
		return nil, errWasmPeer
	}
	timeout := time.AfterFunc(5*time.Second, func() { _ = pipe.Close() })
	line, err := bufio.NewReaderSize(pipe, 256).ReadSlice('\n')
	timeout.Stop()
	_ = pipe.Close()
	endpoint := strings.TrimSuffix(string(line), "\n")
	if filepath.Dir(endpoint) == "/tmp" {
		endpoint = "/private" + endpoint
	}
	var reply *pb.WasmReaderReply
	if err != nil || filepath.Clean(endpoint) != endpoint || filepath.Dir(endpoint) != "/private/tmp" || !strings.HasPrefix(filepath.Base(endpoint), "bunker-reader-") {
		err = errWasmPeer
	} else {
		reply, err = callWasmReader(ctx, endpoint, q)
	}
	if err != nil {
		cancel()
	}
	wait := process.Wait()
	if parent.Err() != nil {
		return nil, parent.Err()
	}
	if err != nil {
		return nil, err
	}
	if wait != nil {
		return nil, errWasmPeer
	}
	return reply, nil
}

func callWasmReader(ctx context.Context, endpoint string, q *pb.WasmReaderRequest) (*pb.WasmReaderReply, error) {
	client, err := api.Dial(ctx, endpoint, "cli")
	if err != nil {
		return nil, errWasmPeer
	}
	defer client.Close()
	q.Header = client.Header("")
	r, err := client.ReadWasm(ctx, q)
	switch status.Code(err) {
	case codes.OK:
		return r, nil
	case codes.Unimplemented:
		return nil, errors.New("the reader needs a matching version of bunkerd")
	case codes.Unavailable:
		return nil, errors.New("reader transport unavailable")
	case codes.FailedPrecondition:
		return nil, errors.New("the meeting point list did not verify")
	case codes.NotFound:
		if q.Action == "prepare" {
			return nil, errors.New("a provider has no verified readiness proof")
		}
		return nil, errors.New("no authorized WASM replica answered")
	}
	return nil, errWasmPeer
}

func writeReaderResult(cmd *cobra.Command, r *pb.WasmReaderReply) error {
	if len(r.Evidence) != 0 {
		return writeBuildOutput(cmd, struct {
			Release    string `json:"release_sha256"`
			Activation string `json:"activation_sha256"`
			Packet     string `json:"evidence_hex"`
			Ready      int    `json:"ready"`
		}{hex.EncodeToString(r.Release), hex.EncodeToString(r.Activation), hex.EncodeToString(r.Evidence), 3})
	}
	out := struct {
		Release    string  `json:"release_sha256"`
		Activation string  `json:"activation_sha256"`
		Provider   string  `json:"provider"`
		Slot       uint32  `json:"slot"`
		Reply      *string `json:"reply,omitempty"`
		Binary     []byte  `json:"reply_base64"`
	}{hex.EncodeToString(r.Release), hex.EncodeToString(r.Activation), hex.EncodeToString(r.Provider), r.Slot, nil, append([]byte{}, r.Reply...)}
	if utf8.Valid(r.Reply) {
		text := string(r.Reply)
		out.Reply = &text
	}
	return writeBuildOutput(cmd, out)
}
