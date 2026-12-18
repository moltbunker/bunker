//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"crypto/sha256"
	"errors"
	"io"
	"path/filepath"
	"unicode/utf8"

	"bunker.local/node/internal/build/vmimage"
	"github.com/spf13/cobra"
)

// Embedded by runtime/builder/package_mac.py. An application or source
// proposal cannot select a native executable or its expected digest.
var macWasmPins string

// Review-only installations can verify a build without shipping a compiler.
var macReviewKit, macReviewImage string

func init() {
	var pin [32]byte
	if macWasmPins != "" || decodePin(macReviewKit, &pin) && decodePin(macReviewImage, &pin) {
		platformBuildCommands = append(platformBuildCommands, wasmCommand)
	}
}

type wasmOptions struct {
	operationID                                   string
	public, creating                              bool
	language                                      string
	digest, route, input, expect, expectHash, out string
}

func wasmCommand() *cobra.Command {
	root := &cobra.Command{Use: "wasm", Short: "Build or run a public, stateless agent locally on this Mac"}
	root.AddCommand(wasmInspectCommand(), wasmReleaseCommand(), wasmPeerCommand(true), wasmPeerCommand(false))
	if macWasmPins == "" {
		root.Short = "Review and deploy public WASM applications on this Mac"
		return root
	}
	root.AddCommand(wasmCreateCommand(), wasmResumeCommand())
	for _, spec := range []struct {
		use, short string
		compiling  bool
	}{
		{"build SOURCE", "Build twice offline and save a component only after a matching test reply", true},
		{"run COMPONENT.wasm", "Invoke one agent.wit request with no state or effects", false},
	} {
		var o wasmOptions
		cmd := &cobra.Command{Use: spec.use, Short: spec.short, Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error { return o.execute(cmd, args[0], spec.compiling) }}
		cmd.Flags().BoolFunc("public", "Authorize only the pinned public file and supplied public input", func(v string) error {
			if v != "true" || o.public {
				return errors.New("pass --public once")
			}
			o.public = true
			return nil
		})
		bindUniqueString(cmd, "sha256", "Approved SHA-256 of the file, lowercase hex", &o.digest)
		bindUniqueString(cmd, "route", "Request route", &o.route)
		cmd.Flags().StringVar(&o.input, "input", "", "Public UTF-8 request bytes (default empty)")
		if spec.compiling {
			cmd.Long = spec.short + ". Use - for source from a pipe. Each new output directory authorizes one build pair. A failed or interrupted build consumes that directory. No deployment or signing."
			bindUniqueString(cmd, "operation-id", "Stable ID for checking or reattaching to this exact build", &o.operationID)
			bindUniqueString(cmd, "language", "Pinned recipe language (c, rust, typescript, javascript, python, go via TinyGo)", &o.language)
			bindUniqueString(cmd, "out", "New directory for this one-shot build, not reused", &o.out)
			cmd.Flags().StringVar(&o.expect, "expect", "", "Exact public test reply, including empty")
			bindUniqueString(cmd, "expect-sha256", "Expected SHA-256 for a binary or long test reply", &o.expectHash)
		} else {
			cmd.Flags().Bool("stdin", false, "Read a binary request from standard input instead of --input")
			bindUniqueString(cmd, "source-out", "Save a proposed C source reply in a new directory for review, without compiling it", &o.out)
		}
		root.AddCommand(cmd)
	}
	return root
}

func readWasmInput(r io.Reader, max int) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if err != nil || len(b) > max {
		return nil, errors.New("unreadable or oversized WASM input")
	}
	return b, nil
}

func (o wasmOptions) execute(cmd *cobra.Command, name string, compiling bool) error {
	var expected [32]byte
	if !o.public || !decodePin(o.digest, &expected) || o.route == "" || len(o.route) > 256 || !utf8.ValidString(o.route) || !utf8.ValidString(o.input) || len(o.input) > 256<<10 {
		return errors.New("expected --public, --sha256, --route and at most 256 KiB of input")
	}
	replyHash := sha256.Sum256([]byte(o.expect))
	const limit = 64 << 10
	input := []byte(o.input)
	if compiling {
		if o.out == "" || cmd.Flags().Changed("expect") == (o.expectHash != "") || !utf8.ValidString(o.expect) || len(o.expect) > 64<<10 || (o.expectHash != "" && !decodePin(o.expectHash, &replyHash)) {
			return errors.New("build requires --out and one of --expect or --expect-sha256")
		}
	} else if stdin, _ := cmd.Flags().GetBool("stdin"); stdin {
		if cmd.Flags().Changed("input") {
			return errors.New("choose --input or --stdin")
		}
		var err error
		input, err = readWasmInput(cmd.InOrStdin(), 256<<10)
		if err != nil {
			return err
		}
	}
	if !compiling {
		return o.runComponent(cmd, name, input, expected)
	}
	var data []byte
	var err error
	if name == "-" {
		data, err = readWasmInput(cmd.InOrStdin(), limit)
	} else {
		var path string
		path, err = filepath.Abs(name)
		if err == nil {
			data, err = vmimage.ReadPinned(cmd.Context(), path, expected, int64(limit))
		}
	}
	if err != nil || len(data) == 0 || sha256.Sum256(data) != expected {
		return errors.New("file unreadable, unsafe, oversized or different from --sha256")
	}
	return o.compile(cmd, data, input, expected, replyHash)
}
