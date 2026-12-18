//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// Operate only through the two installed command surfaces. One exact
// receipt authorizes a local decision, never the release of another hold.
func (s *stageProcess) stagingDecision(t *testing.T, slot Slot, receipt, denial string, already bool) string {
	t.Helper()
	return s.stagingCommand(t, slot, receipt, nil, denial, already)
}

func (s *stageProcess) stagingCommand(t *testing.T, slot Slot, receipt string, retirement []byte, denial string, already bool) string {
	t.Helper()
	f := s.fixture
	encode := hex.EncodeToString
	args := []string{"inspect-staging", "--profile", s.profile, "--provider", encode(s.key), "--requester", encode(slot.Requester[:]),
		"--lease", slot.ID, "--slot", strconv.Itoa(int(slot.Slot)), "--deployment", slot.Deployment,
		"--plan", local(t, "paper-index.yaml"), "--owner", encode(f.pin.Owner[:]), "--agent", encode(f.pin.Agent[:]),
		"--generation", strconv.FormatUint(f.pin.Generation, 10), "--release", encode(f.pin.Digest[:]),
		"--release-approval", stageFile(t, filepath.Join(privateDir(t), "release.hex"), []byte(encode(f.envelope)), 0600),
		"--history", stageFile(t, filepath.Join(privateDir(t), "history.hex"), []byte(encode(f.parent.envelope)+"\n"), 0600),
		"--genesis", encode(f.parent.pin.Digest[:])}
	if receipt != "" {
		args[0] = "release-staging"
		args = append(args, "--receipt-sha256", receipt)
	}
	if retirement != nil {
		args[0] = "inspect-retirement"
		if receipt != "" {
			args[0] = "retire-staging"
		}
		args = append(args, "--retirement", encode(retirement))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunkerd"), args...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = s.dir, []string{}, time.Second
	var stdout, stderr stageLog
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil || bytes.Contains(stderr.data, []byte(s.profile)) ||
		receipt != "" && bytes.Contains(stderr.data, []byte(receipt)) ||
		retirement != nil && bytes.Contains(stderr.data, []byte(encode(retirement))) {
		t.Fatal("staging decision timed out or disclosed its inputs")
	}
	if denial != "" {
		var exit *exec.ExitError
		var result struct {
			Reason string `json:"reason"`
		}
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(stdout.data) != 0 || json.Unmarshal(stderr.data, &result) != nil || result.Reason != denial {
			t.Fatal("wrong staging refusal", err, result.Reason)
		}
		return ""
	}
	var result struct {
		Released bool   `json:"released"`
		Retired  bool   `json:"retired"`
		Already  bool   `json:"already_released"`
		Receipt  string `json:"receipt_sha256"`
		Starts   int64  `json:"starts_ms,string"`
	}
	if err != nil || len(stderr.data) != 0 || json.Unmarshal(stdout.data, &result) != nil || len(result.Receipt) != 64 ||
		retirement != nil && bytes.Contains(stdout.data, []byte(encode(retirement))) {
		t.Fatal("wrong staging output", err)
	}
	if receipt == "" {
		if result.Starts != slot.StartsMS || result.Released != already {
			t.Fatal("wrong staging snapshot")
		}
	} else if !result.Released || result.Already != already || result.Receipt != receipt || result.Retired != (retirement != nil) {
		t.Fatal("wrong withdrawal result")
	}
	return result.Receipt
}

// One reservation can be withdrawn after its service window begins only
// if neither signature could have reached the requester.
func TestDaemonPrefetchRelease(t *testing.T) {
	run := newRequesterScenario(t, false)
	run.closeOwner()
	a, b, c := run.a, run.b, run.c
	hashes := a.reserveCLI(t, run.dep, run.selection, true)
	b.awaitStaged(t)
	c.awaitStaged(t)
	slot := run.members[1].Slot
	b.stagingDecision(t, slot, hashes[1], "profile_locked", false)
	b.stop(t)
	b.stagingDecision(t, slot, hashes[2], "staging_decision_unavailable", false)
	if got := b.stagingDecision(t, slot, "", "", false); got != hashes[1] {
		t.Fatal("provider and requester disagree")
	}
	b.stagingDecision(t, slot, hashes[1], "", false)
	b.stagingDecision(t, slot, hashes[1], "", true)
	if got := b.stagingDecision(t, slot, "", "", true); got != hashes[1] {
		t.Fatal("released receipt changed")
	}
	b.tryStage(t, slot, "provider_stage_unavailable")
	b.stagingDecision(t, slot, hashes[1], "", true)
	a.reserveCLI(t, run.dep, run.selection, false)
	run.launchCLI(t, false, run.selection, "", nil)
	checkProviderActivity(t, c.dir, c.profile, c.generation, "STATE_READY", 2)
	if got := requesterCLI(t, a.profile, true, "inspect", run.dep); got.Phase != "pending" || got.Ready == nil || *got.Ready != 0 || got.Retained == nil || *got.Retained != 0 {
		t.Fatal("withdrawal cannot publish a route")
	}
	requesterCLI(t, a.profile, true, "cancel", run.dep)
	checkProviderActivity(t, a.dir, a.profile, a.generation, "STATE_DRAINING", 0)
	a.stop(t)
	c.stop(t)
}

// The requester has no complete receipt list. A provider can still recover
// its exact acceptance locally before the serving interval.
func TestDaemonPartialStaging(t *testing.T) {
	run := newRequesterAt(t, false, 90*time.Second)
	run.closeOwner()
	a, b, c := run.a, run.b, run.c
	c.stop(t)
	a.reserveCLI(t, run.dep, run.selection, false)
	run.checkPartialReservation(t)
	b.awaitStaged(t)
	run.checkPartialReservation(t)
	checkProviderActivity(t, b.dir, b.profile, b.generation, "STATE_READY", 2)
	a.stop(t)
	b.stop(t)
	slot := run.members[1].Slot
	if time.Now().UnixMilli() >= slot.StartsMS {
		t.Fatal("missed prefetch window")
	}
	receipt := b.stagingDecision(t, slot, "", "", false)
	b.stagingDecision(t, slot, receipt, "", false)
	b.stagingDecision(t, slot, receipt, "", true)
	b.tryStage(t, slot, "provider_stage_unavailable")
}
