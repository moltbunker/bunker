//go:build integration && darwin && cgo

package leases

import (
	"bunker.local/node/internal/testkit"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"bunker.local/node/internal/routing"
)

// This client has no owner credential, database, network or worker. It can
// authenticate public records without inferring any current worker health.
func verifyActivationCLI(t *testing.T, f fixtureRelease, grant routing.Grant, signed []byte) {
	t.Helper()
	verifyActivationReportCLI(t, f, grant.Digest(), signed, grant.ExpiresMS(), nil)
}

func verifyActivationReportCLI(t *testing.T, f fixtureRelease, digest [32]byte, signed []byte, expires int64, handover []routing.SelectionMember) {
	t.Helper()
	dir := privateDir(t)
	releasePath := filepath.Join(dir, "release.hex")
	if err := os.WriteFile(releasePath, []byte(hex.EncodeToString(f.envelope)), 0600); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"network": f.pin.Network, "owner": hex.EncodeToString(f.pin.Owner[:]), "agent": hex.EncodeToString(f.pin.Agent[:]),
		"generation": strconv.FormatUint(f.pin.Generation, 10), "release_sha256": hex.EncodeToString(f.pin.Digest[:]),
		"activation_sha256": hex.EncodeToString(digest[:]), "signature_verified": true, "member_count": float64(3),
		"expires_ms": strconv.FormatInt(expires, 10),
	}
	if handover != nil {
		if len(handover) != 4 {
			t.Fatal("invalid handover fixture")
		}
		// The requester has just obtained a launch approval before the cut.
		// Compare against the original placement, independently of Go recovery.
		key := func(i int) string { return hex.EncodeToString(handover[i].Slot.Provider[:]) }
		want["member_count"] = float64(4)
		want["clock_error_ms"] = "40"
		want["handover_ms"] = strconv.FormatInt(handover[3].Slot.StartsMS, 10)
		want["eligible_providers"] = []any{key(0), key(1), key(2)}
		want["prefetch_sources"] = []any{key(1), key(2)}
	}
	standby := handover != nil
	node := testkit.PaperNode(t, local(t, ".build/bin/bunkerd"))
	wrong := digest
	wrong[0] ^= 1
	for _, test := range []struct {
		pin   [32]byte
		clock bool
	}{
		{wrong, standby}, {digest, !standby}, {digest, standby},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		args := []string{"--node", node, "verify-activation",
			"--network", f.pin.Network, "--owner", hex.EncodeToString(f.pin.Owner[:]),
			"--agent", hex.EncodeToString(f.pin.Agent[:]), "--generation", strconv.FormatUint(f.pin.Generation, 10),
			"--release", hex.EncodeToString(f.pin.Digest[:]), "--activation", hex.EncodeToString(test.pin[:])}
		if test.clock {
			args = append(args, "--clock-error-ms", "40")
		}
		args = append(args, local(t, "paper-index.yaml"), releasePath, "-")
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), args...)
		cmd.Dir, cmd.Env, cmd.Stdin = dir, []string{}, bytes.NewBufferString(hex.EncodeToString(signed)+"\n")
		out, err := cmd.Output()
		expired := ctx.Err()
		cancel()
		if expired != nil {
			t.Fatal(expired)
		}
		if test.pin != digest || test.clock != standby {
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() <= 0 || len(out) > 0 {
				t.Fatal("verifier failed to reject mismatched activation or clock profile")
			}
			continue
		}
		var result map[string]any
		if err != nil || json.Unmarshal(out, &result) != nil || !reflect.DeepEqual(result, want) {
			t.Fatal("independent CLI launch check", err)
		}
	}
}
