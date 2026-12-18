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
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/routing"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type requesterReply struct {
	Plan           string `json:"plan_sha256"`
	Approval       string `json:"approval_id"`
	Deployment     string `json:"deployment_id"`
	Selection      string `json:"selection_sha256"`
	Activation     string `json:"activation_sha256"`
	Release        string `json:"release_sha256"`
	LaunchState    string `json:"launch_state"`
	LaunchApproval string `json:"approval_sha256"`
	Deadline       int64  `json:"valid_until_ms,string"`
	Handover       int64  `json:"handover_ms,string"`
	Expires        int64  `json:"schedule_expires_ms,string"`
	ClockError     int64  `json:"clock_error_ms,string"`
	Generation     string `json:"generation"`
	Phase          string `json:"phase"`
	Revision       string `json:"revision"`
	Ready          *int   `json:"ready"`
	Retained       *int   `json:"retained_remote"`
}

func requesterCLI(t *testing.T, profile string, wantOK bool, args ...string) requesterReply {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), append(args, "--profile", profile)...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = filepath.Dir(profile), []string{}, time.Second
	var stdout, stderr stageLog
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var got requesterReply
	if !wantOK {
		var exit *exec.ExitError
		if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 1 || len(stdout.data) != 0 ||
			string(stderr.data) != "control request conflicts with existing state\n" {
			t.Fatal("expected a redacted placement conflict", err)
		}
		return got
	}
	if err != nil || ctx.Err() != nil || len(stderr.data) != 0 || bytes.Contains(stdout.data, []byte(cmd.Dir)) ||
		json.Unmarshal(stdout.data, &got) != nil {
		t.Fatal("unexpected requester CLI outcome", args[0], err)
	}
	return got
}

// Create the pending intent under the real CLI credential. The in-process
// requester inherits only the stopped daemon's profile and public records.
func requesterFromCLI(t *testing.T, f fixtureRelease) (*transferNode, storage.Intent, string) {
	t.Helper()
	dir := privateDir(t)
	profile := filepath.Join(dir, "requester")
	s := &stageProcess{dir: dir, profile: profile}
	encode := hex.EncodeToString
	s.start(t, []string{"--owner", encode(f.pin.Owner[:]), "--owner-network", f.pin.Network}, "", "")
	manifest := local(t, "paper-index.yaml")
	approval := stageFile(t, filepath.Join(dir, "plan.hex"), []byte(encode(f.planApproval)), 0600)
	digest := f.verify(t).PlanDigest()
	if got := requesterCLI(t, profile, true, "plan", manifest); got.Plan != encode(digest[:]) {
		t.Fatal("requester preview digest")
	}
	got := requesterCLI(t, profile, true, "approve", manifest, approval)
	if got.Plan != encode(digest[:]) || got.Approval != f.approvalID {
		t.Fatal("requester approval binding")
	}
	got = requesterCLI(t, profile, true, "deploy", "--id", "deploy", "--digest", got.Plan, "--approval", got.Approval)
	if got.Deployment == "" || got.Plan != encode(digest[:]) || got.Phase != storage.IntentPending || got.Revision != "1" ||
		got.Ready == nil || *got.Ready != 0 || got.Retained == nil || *got.Retained != 0 {
		t.Fatal("requester intent must start pending without replicas")
	}
	s.stop(t)
	a := &transferNode{node: openNode(t, profile)}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pins, enrolled, err := a.db.ControlEnrollment(ctx)
	if err != nil || !enrolled || pins.CLI == [32]byte{} || !bytes.Equal(a.id.Public(), s.key) || a.db.Recovered() {
		t.Fatal("requester profile continuity", err)
	}
	caller := "cli-" + encode(pins.CLI[:])
	intent, err := a.db.InspectIntent(ctx, caller, got.Deployment)
	if err != nil || intent.ID != got.Deployment || intent.Digest != digest || intent.Phase != storage.IntentPending ||
		intent.Revision != 1 || len(intent.Leases) != 0 {
		t.Fatal("requester intent continuity", err)
	}
	return a, intent, caller
}

// Stop only this control listener. Keep the profile, requester and database
// open so the next listener must recover the same selection from SQLite.
func withPlacementAPI(t *testing.T, a *transferNode, owner identity.Owner, check func()) {
	t.Helper()
	server, err := api.Start(api.Config{Dir: a.profile.Dir(), State: a.db, Owner: owner})
	if err != nil {
		t.Fatal("start requester control", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			t.Error("stop requester control", err)
		}
	}()
	check()
}

func checkPlacementRPC(t *testing.T, profile, role string, req *v1.LockPlacementRequest, want codes.Code, digest [32]byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	client, err := api.Dial(ctx, profile, role)
	if err != nil {
		t.Fatal("open placement client", err)
	}
	defer client.Close()
	request := proto.Clone(req).(*v1.LockPlacementRequest)
	request.Header = client.Header("")
	got, err := client.LockPlacement(ctx, request)
	if ctx.Err() != nil || status.Code(err) != want || (err != nil && got != nil) {
		t.Fatal("unexpected placement RPC result", role, status.Code(err))
	}
	if err != nil {
		if strings.Contains(err.Error(), profile) || strings.Contains(err.Error(), req.DeploymentId) {
			t.Fatal("placement RPC leaked request data")
		}
		return
	}
	if got.GetRequestId() != request.Header.RequestId || got.Generation != req.Generation ||
		got.DeploymentId != req.DeploymentId || !bytes.Equal(got.SelectionSha256, digest[:]) {
		t.Fatal("placement RPC response binding")
	}
}

func lockPlacementCLI(t *testing.T, a *transferNode, f fixtureRelease, intent storage.Intent, slots [3]Slot, contacts []p2p.Contact) func() {
	t.Helper()
	if len(contacts) != len(slots) {
		t.Fatal("expected three placement contacts")
	}
	dir := privateDir(t)
	profile, pin, encode := a.profile.Dir(), f.pin, hex.EncodeToString
	plan := stageFile(t, filepath.Join(dir, "plan.hex"), []byte(encode(f.planApproval)), 0600)
	release := stageFile(t, filepath.Join(dir, "release.hex"), []byte(encode(f.envelope)), 0600)
	req := &v1.LockPlacementRequest{
		Generation: a.db.Generation(), DeploymentId: intent.ID, ManifestYaml: loadLocal(t, "paper-index.yaml"),
		PlanApproval: f.planApproval, ReleaseApproval: f.envelope, Owner: pin.Owner[:], Agent: pin.Agent[:],
		ReleaseSha256: pin.Digest[:], ReleaseGeneration: pin.Generation, StartMs: slots[0].StartsMS, EndMs: slots[0].EndsMS,
	}
	var members [3]routing.SelectionMember
	for i, slot := range slots {
		c := contacts[i]
		ep, err := p2p.ReadinessEndpoint(pin.Network, c)
		if err != nil || !bytes.Equal(slot.Provider[:], c.PublicKey) {
			t.Fatal("placement contact mismatch", i, err)
		}
		members[i] = routing.SelectionMember{Slot: slot, Endpoint: ep}
		addrs := slices.Clone(c.Addrs)
		slices.Sort(addrs)
		req.Members = append(req.Members, &v1.PlacementTarget{Job: slot.Job, Lease: slot.ID, Provider: c.PublicKey, Addresses: addrs})
	}
	v := f.verify(t)
	digest, err := routing.SelectPlacement(v, intent.ID, members)
	if err != nil {
		t.Fatal("expected placement digest", err)
	}
	run := func(targets [3]routing.SelectionMember, wantOK bool) {
		t.Helper()
		args := []string{"lock-placement", local(t, "paper-index.yaml"), plan, release,
			"--deployment", intent.ID, "--owner", encode(pin.Owner[:]), "--agent", encode(pin.Agent[:]),
			"--release", encode(pin.Digest[:]), "--release-generation", strconv.FormatUint(pin.Generation, 10),
			"--start-ms", strconv.FormatInt(req.StartMs, 10), "--end-ms", strconv.FormatInt(req.EndMs, 10)}
		for i, m := range targets {
			s := m.Slot
			args = append(args, "--member", s.Job+","+s.ID+","+encode(s.Provider[:])+","+strings.Join(contacts[i].Addrs, ","))
		}
		got := requesterCLI(t, profile, wantOK, args...)
		if wantOK && (got.Deployment != intent.ID || got.Selection != encode(digest[:]) || got.Generation != strconv.FormatUint(req.Generation, 10)) {
			t.Fatal("CLI placement response binding")
		}
	}
	owner, err := identity.PinOwner(pin.Network, encode(pin.Owner[:]))
	if err != nil {
		t.Fatal(err)
	}
	other, err := identity.PinOwner(pin.Network, encode(slots[1].Provider[:]))
	if err != nil || other == owner {
		t.Fatal("invalid alternate owner", err)
	}
	// Try a different valid selection before the intended one. A mutation
	// hidden behind any refusal would block the first authorized lock.
	changed := members
	changed[1].Slot.Job += "-other"
	alternate, err := routing.SelectPlacement(v, intent.ID, changed)
	if err != nil || alternate == digest {
		t.Fatal("expected a distinct valid placement", err)
	}
	denied := proto.Clone(req).(*v1.LockPlacementRequest)
	denied.Members[1].Job = changed[1].Slot.Job
	withPlacementAPI(t, a, other, func() {
		checkPlacementRPC(t, profile, "cli", denied, codes.FailedPrecondition, alternate)
	})
	withPlacementAPI(t, a, owner, func() {
		checkPlacementRPC(t, profile, "desktop", denied, codes.PermissionDenied, alternate)
		denied.Generation--
		checkPlacementRPC(t, profile, "cli", denied, codes.FailedPrecondition, alternate)
		run(members, true)
		checkPlacementRPC(t, profile, "cli", req, codes.OK, digest)
	})
	withPlacementAPI(t, a, owner, func() {
		run(changed, false)
		run(members, true)
	})
	return func() {
		t.Helper()
		// After the offline reads, restart the original standalone daemon
		// without listeners. Replaying a lock must never restart the service.
		s := &stageProcess{dir: filepath.Dir(profile), profile: profile, key: slots[0].Provider[:]}
		s.start(t, []string{"--owner", encode(pin.Owner[:]), "--owner-network", pin.Network}, "", "")
		generation, err := strconv.ParseUint(s.generation, 10, 64)
		if err != nil || generation <= req.Generation {
			t.Fatal("requester boot continuity")
		}
		checkPlacementRPC(t, profile, "cli", req, codes.FailedPrecondition, digest)
		req.Generation = generation
		run(members, true)
		run(changed, false)
		checkProviderActivity(t, s.dir, profile, s.generation, "STATE_READY", 0)
		requesterCLI(t, profile, true, "drain")
		checkPlacementRPC(t, profile, "cli", req, codes.FailedPrecondition, digest)
		s.stop(t)
	}
}
