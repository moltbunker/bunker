//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
)

type launchReply struct {
	Deployment   string `json:"deployment_id"`
	Selection    string `json:"selection_sha256"`
	Activation   string `json:"activation_sha256"`
	Generation   string `json:"generation"`
	Approval     string `json:"approval_sha256"`
	Packet       string `json:"packet_hex"`
	Ready        uint32 `json:"ready"`
	Retained     uint32 `json:"retained_remote"`
	Deadline     int64  `json:"valid_until_ms,string"`
	RecoveryOnly bool   `json:"recovery_only"`
}

func (r requesterScenario) launchCLI(t *testing.T, ok bool, selection, activation string, approval []byte) launchReply {
	t.Helper()
	return r.launchPlacementCLI(t, false, ok, selection, activation, approval)
}

func (r requesterScenario) launchPlacementCLI(t *testing.T, standby, ok bool, selection, activation string, approval []byte) launchReply {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	args := []string{"prepare-launch", "--profile", r.a.profile, "--deployment", r.dep, "--selection", selection}
	if standby {
		args = append(args, "--standby")
	}
	if approval != nil {
		args[0] = "commit-launch"
		path := stageFile(t, filepath.Join(privateDir(t), "launch.hex"), []byte(hex.EncodeToString(approval)), 0600)
		args = append(args, "--activation", activation, path)
	}
	cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), args...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = r.a.dir, []string{}, time.Second
	var stderr stageLog
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if !ok {
		var exit *exec.ExitError
		if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 || len(stderr.data) == 0 ||
			bytes.Contains(stderr.data, []byte(r.a.profile)) || bytes.Contains(stderr.data, []byte(selection)) {
			t.Fatal("expected redacted rejection", args[0], err)
		}
		return launchReply{}
	}
	var row launchReply
	if err != nil || ctx.Err() != nil || len(stderr.data) != 0 || len(out) > 66560 || json.Unmarshal(out, &row) != nil ||
		row.Deployment != r.dep || row.Selection != selection || row.Generation != r.a.generation {
		t.Fatal("invalid launch response", args[0], err)
	}

	if approval == nil {
		if row.Ready != 3 || row.Retained != 2 || len(row.Activation) != 64 || row.Packet == "" || row.Deadline <= time.Now().UnixMilli() || row.Approval != "" {
			t.Fatalf("wrong evidence summary, ready %d retained %d", row.Ready, row.Retained)
		}
	} else if h := sha256.Sum256(approval); row.Activation != activation || row.Approval != hex.EncodeToString(h[:]) || row.Packet != "" {
		t.Fatal("wrong committed packet")
	}
	return row
}

func launchWindowEnabled() bool {
	mode := os.Getenv("BUNKER_TEST_PROVIDER_DESKTOP")
	return mode == "1" || mode == "visual"
}

func (r requesterScenario) checkLaunchDesktop(t *testing.T, state string, deadline int64) {
	a := r.a
	t.Helper()
	if !launchWindowEnabled() {
		return
	}
	// Compare the temporary Electron fixture to the authenticated CLI
	// without passing any control credentials or the raw approval.
	row := requesterCLI(t, a.profile, true, "inspect", r.dep)
	ids := []string{row.Deployment, row.Plan, row.Release, row.Selection, row.Activation, row.LaunchApproval}
	if row.Handover != 0 {
		ids = append(ids, strconv.FormatInt(row.Handover, 10), strconv.FormatInt(row.Expires, 10), strconv.FormatInt(row.ClockError, 10))
	}
	phase := row.LaunchState
	if phase == "" {
		phase = "pending"
	}
	if phase != state || row.Deadline != deadline {
		t.Fatal("wrong launch state or deadline")
	}
	expected := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	run, stop := context.WithTimeout(t.Context(), 40*time.Second)
	defer stop()
	args := []string{"apps/desktop/tests/electron.mjs", "--launch", "--capture"}
	if os.Getenv("BUNKER_TEST_PROVIDER_DESKTOP") == "visual" {
		t.Log("visual Electron check only, no foreground keyboard input")
		args = append(args, "--visual-only")
	}
	cmd := exec.CommandContext(run, "node", args...)
	cmd.Dir, cmd.WaitDelay = local(t, "."), time.Second
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "BUNKER_TEST_PROVIDER_PROFILE=" + a.profile,
		"BUNKER_TEST_LAUNCH_STATE=" + state,
		"BUNKER_TEST_LAUNCH_DEADLINE=" + strconv.FormatInt(deadline, 10),
		"BUNKER_TEST_LAUNCH_EXPECTED=" + hex.EncodeToString(expected[:])}
	var failure stageLog
	cmd.Stderr = &failure
	if err := cmd.Run(); err != nil {
		// Only the test's closed error categories, never process output.
		for _, name := range []string{
			"No paired desktop launch", "Desktop launch differs from CLI", "Launch counts or expiry differ from CLI",
			"Stale counts after requester restart", "Missing launch state", "Keyboard refresh failed", "Missing fresh rendered counts",
			"Launch keyboard session locked", "Launch content has no focus", "Launch window hidden",
			"Refresh control has no focus", "Launch window has no focus", "Keyboard refresh did not start", "Review screen did not settle",
			"Expired evidence persisted", "Early expiry or lost decision", "Expired claims returned",
			"Launch did not recover after reconnect", "Launch view overflow at minimum width",
			"Unexpected provider slots", "Missing reservation count", "Unexpected bridge", "Disabled menu action",
			"Missing public identifier", "No renderer confirmation", "AssertionError", "Expected a matching disposable",
		} {
			if bytes.Contains(failure.data, []byte(name)) {
				t.Fatal("requester desktop check", state, name, err)
			}
		}
		t.Fatal("requester desktop check", state, err)
	}
	checkProviderActivity(t, a.dir, a.profile, a.generation, "STATE_READY", 2)
}

// The signed activation crosses the actual CLI and local control socket.
// No requester, provider or owner database is opened by this test driver.
func TestDaemonLaunch(t *testing.T) {
	r := newRequesterScenario(t, true)
	a, b, c := r.a, r.b, r.c
	wrong := hex.EncodeToString(r.f.pin.Agent[:])
	if cold := requesterCLI(t, a.profile, true, "inspect", r.dep); cold.Phase != "pending" || cold.Activation != "" ||
		cold.Release != "" || cold.LaunchState != "" || cold.Deadline != 0 || cold.Ready == nil || *cold.Ready != 0 ||
		cold.Retained == nil || *cold.Retained != 0 {
		t.Fatal("cold inspection inferred launch evidence")
	}
	r.launchCLI(t, false, r.selection, "", nil)
	receipts := a.reserveCLI(t, r.dep, r.selection, true)
	b.awaitStaged(t)
	c.awaitStaged(t)
	r.checkLaunchDesktop(t, "pending", 0)
	r.launchCLI(t, false, wrong, "", nil)
	first := r.launchCLI(t, true, r.selection, "", nil)
	if first.RecoveryOnly || r.launchCLI(t, true, r.selection, "", nil) != first {
		t.Fatal("failed to repeat first review")
	}
	h, err := hex.DecodeString(first.Activation)
	if err != nil {
		t.Fatal(err)
	}
	digest := [32]byte(h)
	inspect := func(signed []byte, deadline int64) {
		t.Helper()
		view := requesterCLI(t, a.profile, true, "inspect", r.dep)
		phase, approval := "prepared", ""
		if signed != nil {
			sum := sha256.Sum256(signed)
			phase, approval = "committed", hex.EncodeToString(sum[:])
		}
		ready, retained := 0, 0
		if deadline != 0 {
			ready, retained = 3, 2
		}
		if view.Deployment != r.dep || view.Selection != r.selection || view.Activation != first.Activation ||
			view.Release != hex.EncodeToString(r.f.pin.Digest[:]) || view.LaunchState != phase || view.LaunchApproval != approval ||
			view.Deadline != deadline || view.Ready == nil || *view.Ready != ready || view.Retained == nil || *view.Retained != retained {
			t.Fatal("wrong inspection state", phase, ready)
		}
	}
	inspect(nil, first.Deadline)
	packet, err := hex.DecodeString(first.Packet)
	if err != nil {
		t.Fatal(err)
	}
	r.approve(false, digest, packet[:len(packet)-1])
	original := r.approve(true, digest, packet)
	// Crash after the owner journal commits but before the daemon does.
	a.crash(t)
	a.start(t, r.args, r.listen, "")
	inspect(nil, 0)
	r.launchCLI(t, false, r.selection, first.Activation, original)
	if retry := a.reserveCLI(t, r.dep, r.selection, true); retry != receipts {
		t.Fatal("receipts changed on recovery")
	}
	r.checkLaunchDesktop(t, "prepared", 0)
	refreshed := r.launchCLI(t, true, r.selection, "", nil)
	if refreshed.Activation != first.Activation || !refreshed.RecoveryOnly || refreshed.Packet == first.Packet {
		t.Fatal("lost original schedule or reused claims")
	}
	packet, err = hex.DecodeString(refreshed.Packet)
	if err != nil {
		t.Fatal(err)
	}
	signed := r.approve(true, digest, packet)
	r.closeOwner()
	if bytes.Equal(signed, original) {
		t.Fatal("owner failed to bind fresh claims")
	}

	r.launchCLI(t, false, r.selection, first.Activation, original)
	r.launchCLI(t, true, r.selection, first.Activation, signed)
	r.launchCLI(t, true, r.selection, first.Activation, signed)
	inspect(signed, refreshed.Deadline)
	r.checkLaunchDesktop(t, "committed", refreshed.Deadline)
	// A second interruption loses the final acknowledgement. There is no
	// need to contact either provider to confirm the exact durable decision.
	a.crash(t)
	b.stop(t)
	c.stop(t)
	// No local activation is installed on B yet. An issued proof is
	// already enough to block an operator withdrawal, even across restart.
	b.stagingDecision(t, r.members[1].Slot, "", "staging_decision_unavailable", false)
	b.stagingDecision(t, r.members[1].Slot, receipts[1], "staging_decision_unavailable", false)
	a.start(t, r.args, r.listen, "")
	inspect(signed, 0)
	r.checkLaunchDesktop(t, "committed", 0)
	r.launchCLI(t, false, r.selection, "", nil)
	r.launchCLI(t, false, r.selection, first.Activation, original)
	r.launchCLI(t, true, r.selection, first.Activation, signed)
	a.stop(t)

	profile, key := readerProfile(t)
	contacts := []p2p.Contact{a.contact, b.contact, c.contact}
	listing := p2p.PaperListing{Release: r.f.envelope, Activation: signed, Contacts: contacts}
	a.serve(t, listing, digest, key, "", false)
	a.serveWithSelection(t, listing, digest, key, "", wrong, false)
	a.serveWithSelection(t, listing, digest, key, r.members[0].Slot.ID, r.selection, false)
	other := listing
	other.Activation = original
	a.serveWithSelection(t, other, digest, key, "", r.selection, false)
	a.serveWithSelection(t, listing, digest, key, "", r.selection, true)
	inspect(signed, 0)
	r.checkLaunchDesktop(t, "committed", 0)
	b.serve(t, listing, digest, key, r.members[1].Slot.ID, true)
	c.serve(t, listing, digest, key, r.members[2].Slot.ID, true)
	ctx := t.Context()
	client := openNode(t, profile)
	pin := r.f.pin
	host, err := p2p.Start(ctx, client.id, p2p.Config{Network: pin.Network, Enabled: true, OutboundOnly: true, Invited: []ed25519.PublicKey{a.key, b.key, c.key}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	for i, contact := range contacts {
		req := p2p.PaperRequest{Agent: pin.Agent, Release: pin.Digest, Generation: pin.Generation, Activation: digest,
			Endpoint: r.members[i].Endpoint, Route: "search", Input: []byte("search")}
		got, err := host.QueryPaper(ctx, contact, req)
		if err != nil || string(got) != "p002\np003" {
			t.Fatal("wrong activated provider result", i, err)
		}
		if _, err := host.QueryOffer(ctx, contact); err == nil {
			t.Fatal("activated provider offered second placement")
		}
	}

	if err := errors.Join(host.Close(), client.db.Shutdown(ctx), client.id.Close(), client.profile.Close()); err != nil {
		t.Fatal(err)
	}
	a.crash(t)
	b.stop(t)
	uri := "bunker://" + hex.EncodeToString(pin.Agent[:]) + "/paper-index@" + hex.EncodeToString(pin.Digest[:])
	checkReaderCLI(t, profile, r.f, digest, signed, contacts[1:], uri, func() {
		c.crash(t)
		c.serve(t, listing, digest, key, "", true)
	})
	c.stop(t)
	a.serveWithSelection(t, listing, digest, key, "", r.selection, true)
	requesterCLI(t, a.profile, true, "cancel", r.dep)
	requesterCLI(t, a.profile, true, "cancel", r.dep)
	checkProviderActivity(t, a.dir, a.profile, a.generation, "STATE_DRAINING", 0)
	a.stop(t)
	a.serveWithSelection(t, listing, digest, key, "", r.selection, false)
}
