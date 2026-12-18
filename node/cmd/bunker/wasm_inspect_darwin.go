//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"crypto/sha256"
	"path/filepath"
	"regexp"

	"bunker.local/node/internal/authoring"
	"github.com/spf13/cobra"
)

var wasmReviewRoute = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

func readPrivateBuildFile(ctx context.Context, path string, limit int64) ([]byte, error) {
	return authoring.ReadPrivateFile(ctx, path, limit)
}

func wasmInspectCommand() *cobra.Command {
	return &cobra.Command{
		Use: "inspect BUILD_DIR", Short: "Review public digests and test route without executing the component", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := filepath.Abs(args[0])
			if err != nil {
				return errWasmReview
			}
			result, err := authoringControl(cmd).inspectBuild(cmd.Context(), dir)
			if err != nil {
				return err
			}
			raw := result.Receipt
			b, err := installedKit().CheckPins(raw)
			if err != nil {
				return err
			}
			language := profileLanguage(b.Profile)
			if language == "c" {
				language = ""
			}
			return writeBuildOutput(cmd, struct {
				Language  string `json:"language,omitempty"`
				Component string `json:"component"`
				Receipt   string `json:"receipt"`
				Source    string `json:"source"`
				Route     string `json:"route"`
				Input     string `json:"input"`
				Expected  string `json:"expected"`
			}{language, b.Component, buildHex(sha256.Sum256(raw)), b.Source, b.Route, b.Input, b.Expected})
		},
	}
}
