//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/profile"
)

func localHarness(dir string) *api.HarnessConfig {
	var signer [32]byte
	if macWasmPins == "" || !readerDigest(macOwnerPin, &signer) || os.Geteuid() == 0 || os.Getuid() != os.Geteuid() ||
		!filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return nil
	}
	account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil || !filepath.IsAbs(account.HomeDir) {
		return nil
	}
	// Vaults stay outside the node profile. Only the original account's
	// default node may resume the adapter's existing journals.
	root := dir + ".harness"
	if dir == profile.DefaultDir(account.HomeDir) {
		root = filepath.Join(account.HomeDir, ".bunker-harness")
	}
	return &api.HarnessConfig{Root: root, Consent: func(ctx context.Context, detail string) bool {
		return harnessConsent(ctx, dir, detail)
	}}
}
