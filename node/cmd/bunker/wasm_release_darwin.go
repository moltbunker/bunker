//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"github.com/spf13/cobra"
)

var errWasmReview = errors.New("expected a reviewed build, exact pins, three providers and a bounded public canary")

func wasmConsent(cmd *cobra.Command, public *bool) {
	cmd.Flags().BoolFunc("public", "Authorize only the explicit public inputs for this operation", func(value string) error {
		if value != "true" || *public {
			return errors.New("pass --public once")
		}
		*public = true
		return nil
	})
}

// No owner key is available to this process. The independent authority
// reviews the actual bytes of a canonical record, never the CLI's JSON.
func wasmReleaseCommand() *cobra.Command {
	var owner, agent, component, receipt, previous, input string
	var routes, providers, spares []string
	var generation, seconds uint64
	var public, stdin bool
	cmd := &cobra.Command{
		Use: "release BUILD_DIR", Short: "Prepare an unsigned release for three public WASM replicas", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := filepath.Abs(args[0])
			if err != nil || len(providers) != 3 || len(spares) > 3 || len(input) > 1024 {
				return errWasmReview
			}
			q := &pb.PrepareWasmReleaseRequest{
				Header: &pb.Header{}, Public: public, Directory: dir, Owner: mustPinBytes(owner),
				Agent: mustPinBytes(agent), Component: mustPinBytes(component), Receipt: mustPinBytes(receipt),
				Generation: generation, Previous: mustPinBytes(previous), Seconds: seconds,
				Probe: []byte(input), AdditionalRoutes: routes,
			}
			for i, p := range providers {
				key, address, ok := strings.Cut(p, "@")
				if !ok {
					return errWasmReview
				}
				q.Providers = append(q.Providers, &pb.WasmReleasePeer{Slot: uint32(i + 1), Key: mustPinBytes(key), Endpoint: address})
			}
			for _, spec := range spares {
				slot, peer, ok := strings.Cut(spec, "=")
				if !ok || len(slot) != 1 || slot[0] < '1' || slot[0] > '3' {
					return errWasmReview
				}
				key, addr, ok := strings.Cut(peer, "@")
				if !ok {
					return errWasmReview
				}
				q.Spares = append(q.Spares, &pb.WasmReleasePeer{Slot: uint32(slot[0] - '0'), Key: mustPinBytes(key), Endpoint: addr})
			}
			if previous != "" && q.Previous == nil || rpc.CheckWasmReleaseRequest(q) != nil {
				return errWasmReview
			}
			if stdin {
				if cmd.Flags().Changed("input") {
					return errWasmReview
				}
				ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
				defer cancel()
				in := cmd.InOrStdin()
				if file, ok := in.(*os.File); ok {
					in = controlStdin{ctx, file}
				}
				q.Probe, err = readWasmInput(in, 1024)
				if err != nil || ctx.Err() != nil {
					return errWasmReview
				}
			}
			c := authoringControl(cmd)
			ctx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
			defer cancel()
			if err := c.ensure(ctx); err != nil {
				return err
			}
			var draft *pb.WasmReleaseDraft
			err = c.call(ctx, func(ctx context.Context, client *api.Client) error {
				q.Header = client.Header("")
				var e error
				draft, e = client.PrepareWasmRelease(ctx, q)
				return e
			})
			if errors.Is(err, errAgentState) || errors.Is(err, errAgentInput) {
				return errWasmReview
			}
			if err != nil {
				return err
			}
			if _, err := installedKit().CheckPins(draft.ReceiptJson); err != nil {
				return errWasmReview
			}
			body := draft.Payload
			r, err := records.DecodeUnsigned[wasmapp.Release](body)
			if err != nil {
				return errWasmReview
			}
			return writeBuildOutput(cmd, struct {
				Release    string   `json:"release_sha256"`
				Payload    string   `json:"release_hex"`
				Component  string   `json:"component_sha256"`
				Receipt    string   `json:"receipt_sha256"`
				Agent      string   `json:"agent"`
				Generation uint64   `json:"generation"`
				Providers  []string `json:"providers"`
				Spares     []string `json:"spares,omitempty"`
				Routes     []string `json:"routes"`
				Expires    int64    `json:"expires"`
			}{buildHex(sha256.Sum256(body)), hex.EncodeToString(body), component, receipt, agent, generation, providers, spares, r.Routes, r.Expires})
		},
	}
	wasmConsent(cmd, &public)
	bindUniqueString(cmd, "owner", "Trusted owner public key", &owner)
	bindUniqueString(cmd, "agent", "Stable 32-byte agent ID in hex", &agent)
	bindUniqueString(cmd, "sha256", "Approved component digest", &component)
	bindUniqueString(cmd, "receipt-sha256", "Independently reviewed local build receipt SHA-256", &receipt)
	bindUniqueString(cmd, "previous", "Previous signed release digest for a successor", &previous)
	cmd.Flags().Uint64Var(&generation, "generation", 1, "Consecutive release number")
	cmd.Flags().Uint64Var(&seconds, "seconds", 900, "Seconds until the run ends, at most 366 days")
	cmd.Flags().StringVar(&input, "input", "", "Public test input matching the receipt")
	cmd.Flags().BoolVar(&stdin, "stdin", false, "Read public test bytes from stdin instead of --input")
	cmd.Flags().StringArrayVar(&providers, "provider", nil, "Ordered provider-key@loopback-multiaddress, three times")
	cmd.Flags().StringArrayVar(&spares, "spare", nil, "Optional SLOT=KEY@MULTIADDRESS, once per slot in ascending order")
	cmd.Flags().StringArrayVar(&routes, "allow-route", nil, "Additional public route besides the tested route")
	return cmd
}
