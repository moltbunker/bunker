//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

var errWasmCreateInput = errors.New("wasm_create_input")

// Keep source and probe off the command line. The caller authorizes the
// exact source and expected output separately from the stdin envelope.
func wasmCreateCommand() *cobra.Command {
	o := wasmOptions{creating: true}
	cmd := &cobra.Command{
		Use: "create", Short: "Build and test a public agent from a source and input JSON object on stdin",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) != 0 {
				return errWasmCreateInput
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			var sourcePin, replyPin [32]byte
			if !o.public || !decodePin(o.digest, &sourcePin) || !decodePin(o.expectHash, &replyPin) ||
				!wasmReviewRoute.MatchString(o.route) || !filepath.IsAbs(o.out) || o.out != filepath.Clean(o.out) || o.out == "/" {
				return errWasmCreateInput
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 10*time.Second)
			defer cancel()
			in := cmd.InOrStdin()
			if file, ok := in.(*os.File); ok {
				in = controlStdin{ctx, file}
			}
			req, err := readWasmCreate(in, sourcePin)
			if err != nil || ctx.Err() != nil {
				if ctx.Err() == context.Canceled {
					return errors.New("wasm_create_cancelled")
				}
				if ctx.Err() != nil {
					return errors.New("wasm_create_timeout")
				}
				return errWasmCreateInput
			}
			return o.compile(cmd, []byte(req.Source), []byte(req.Input), sourcePin, replyPin)
		},
	}
	wasmConsent(cmd, &o.public)
	bindUniqueString(cmd, "operation-id", "Stable ID for checking or reattaching to this exact build", &o.operationID)
	bindUniqueString(cmd, "language", "Pinned recipe language (c, rust, typescript, javascript, python, go via TinyGo)", &o.language)
	bindUniqueString(cmd, "sha256", "Approved public source SHA-256", &o.digest)
	bindUniqueString(cmd, "route", "Public test route", &o.route)
	bindUniqueString(cmd, "expect-sha256", "Expected public reply SHA-256", &o.expectHash)
	bindUniqueString(cmd, "out", "Absolute path of a new, one-shot build directory", &o.out)
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errWasmCreateInput })
	return cmd
}

func readWasmCreate(in io.Reader, sourcePin [32]byte) (wasmCreateRequest, error) {
	const maxSource, maxProbe = 64 << 10, 1024
	// Each byte can expand to a six-character JSON control escape.
	raw, err := readWasmInput(in, 6*(maxSource+maxProbe)+32)
	var req wasmCreateRequest
	if err != nil || !utf8.Valid(raw) || json.Unmarshal(raw, &req) != nil ||
		len(req.Source) == 0 || len(req.Source) > maxSource || strings.IndexByte(req.Source, 0) >= 0 ||
		len(req.Input) > maxProbe || strings.IndexByte(req.Input, 0) >= 0 || sha256.Sum256([]byte(req.Source)) != sourcePin {
		return wasmCreateRequest{}, errWasmCreateInput
	}
	// Require the desktop's JSON.stringify({source, input}) representation.
	// Round-tripping rejects nulls, missing or duplicate fields, aliases and
	// unpaired UTF-16 surrogates that encoding/json would silently replace.
	var encoded bytes.Buffer
	enc := json.NewEncoder(&encoded)
	enc.SetEscapeHTML(false)
	// Go always escapes these two separators even with HTML escaping off.
	raw = bytes.ReplaceAll(raw, []byte("\u2028"), []byte(`\u2028`))
	raw = bytes.ReplaceAll(raw, []byte("\u2029"), []byte(`\u2029`))
	if enc.Encode(req) != nil || !bytes.Equal(bytes.TrimSuffix(encoded.Bytes(), []byte("\n")), bytes.TrimSuffix(raw, []byte("\n"))) {
		return wasmCreateRequest{}, errWasmCreateInput
	}
	return req, nil
}
