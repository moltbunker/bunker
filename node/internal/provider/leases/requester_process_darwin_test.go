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
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/routing"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *stageProcess) awaitStaged(t *testing.T) {
	t.Helper()
	// The provider gives one pull and attach operation up to 20 seconds.
	// Bound observation separately and allow one second for log delivery.
	select {
	case <-s.running.staged:
	case <-s.running.done:
		t.Fatal("provider stopped before staging")
	case <-t.Context().Done():
		t.Fatal("staging observation canceled")
	case <-time.After(21 * time.Second):
		t.Fatal("provider did not validate the public component")
	}
}

func (s *stageProcess) reserveCLI(t *testing.T, deployment, selection string, ok bool) [3]string {
	t.Helper()
	hashes := s.reservePlacementCLI(t, deployment, selection, false, ok)
	if !ok {
		return [3]string{}
	}
	return [3]string(hashes)
}

func (s *stageProcess) reservePlacementCLI(t *testing.T, deployment, selection string, standby, ok bool) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	args := []string{"reserve-placement", "--profile", s.profile, "--deployment", deployment, "--selection", selection}
	want := 3
	if standby {
		args = append(args, "--standby")
		want = 4
	}
	cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), args...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = s.dir, []string{}, time.Second
	var stdout, stderr stageLog
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if !ok {
		var exit *exec.ExitError
		if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 1 || len(stdout.data) != 0 || !bytes.Contains(stderr.data, []byte("Reservations may still be held")) ||
			bytes.Contains(stderr.data, []byte(selection)) || bytes.Contains(stderr.data, []byte(s.profile)) {
			t.Fatal("expected redacted uncertain reservation", err)
		}
		return nil
	}
	var reply struct {
		Deployment string   `json:"deployment_id"`
		Selection  string   `json:"selection_sha256"`
		Generation string   `json:"generation"`
		Receipts   []string `json:"receipt_sha256"`
	}

	if err != nil || ctx.Err() != nil || len(stderr.data) != 0 || json.Unmarshal(stdout.data, &reply) != nil || reply.Selection != selection || reply.Deployment != deployment || reply.Generation != s.generation || len(reply.Receipts) != want {
		t.Fatal("unexpected reservation response", err)
	}
	for i, h := range reply.Receipts {
		raw, err := hex.DecodeString(h)
		if err != nil || len(raw) != 32 || [32]byte(raw) == [32]byte{} || slices.Contains(reply.Receipts[:i], h) {
			t.Fatal("invalid receipt hash")
		}
	}
	return reply.Receipts
}

func (s *stageProcess) denyReservation(t *testing.T, role, deployment string, selection []byte, boot uint64, want codes.Code) {
	t.Helper()
	s.denyReservationProfile(t, role, deployment, selection, boot, false, want)
}

func (s *stageProcess) denyReservationProfile(t *testing.T, role, deployment string, selection []byte, boot uint64, standby bool, want codes.Code) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := api.Dial(ctx, s.profile, role)
	if err != nil {
		t.Fatal("open authenticated client", err)
	}
	defer client.Close()
	reply, err := client.ReservePlacement(ctx, &v1.ReservePlacementRequest{Header: client.Header(""), Generation: boot, DeploymentId: deployment, SelectionSha256: selection, Standby: standby})
	if status.Code(err) != want || reply != nil {
		t.Fatal("unexpected authorization result", status.Code(err))
	}
}

type requesterScenario struct {
	f                      fixtureRelease
	approve                approveSchedule
	closeOwner             func()
	a, b, c, d             *stageProcess
	dep, selection, listen string
	members                []routing.SelectionMember
	args                   []string
}

// All nodes use actual foreground daemons and live macOS telemetry.
// The test has no access to their databases, signing keys or control state
// outside the normal authenticated clients.
func newRequesterScenario(t *testing.T, desktopLaunch bool) requesterScenario {
	t.Helper()
	return newRequesterAt(t, desktopLaunch, 0)
}

func newRequesterAt(t *testing.T, desktopLaunch bool, delay time.Duration) requesterScenario {
	t.Helper()
	return newRequesterPlacement(t, desktopLaunch, delay, 0)
}

func newRequesterPlacement(t *testing.T, desktopLaunch bool, delay, handover time.Duration) requesterScenario {
	t.Helper()
	return newRequesterPlacementUntil(t, desktopLaunch, delay, handover, 3*time.Minute)
}

func newRequesterPlacementUntil(t *testing.T, desktopLaunch bool, delay, handover, duration time.Duration) requesterScenario {
	t.Helper()
	f, approve, closeOwner := fixtureWithOwner(t, true)
	worker, _ := localImage(t, "bunker-worker")
	validator, _ := localImage(t, "bunker-validator")
	a, b, c := newStageProcess(t, f, worker, validator), newStageProcess(t, f, worker, validator), newStageProcess(t, f, worker, validator)
	r := requesterScenario{f: f, approve: approve, closeOwner: closeOwner, a: a, b: b, c: c}
	if handover != 0 {
		r.d = newStageProcess(t, f, worker, validator)
	}
	return r.beginPlacement(t, desktopLaunch, delay, handover, duration)
}

func (r requesterScenario) beginPlacement(t *testing.T, desktopLaunch bool, delay, handover, duration time.Duration) requesterScenario {
	t.Helper()
	f, a, b, c, d := r.f, r.a, r.b, r.c, r.d
	v := f.verify(t)
	pin, encode := f.pin, hex.EncodeToString
	gen := strconv.FormatUint(pin.Generation, 10)
	enroll := []string{"--network", pin.Network, "--owner", encode(pin.Owner[:]), "--owner-network", pin.Network, "--invite", encode(b.key), "--invite", encode(c.key)}
	nodes := []*stageProcess{a, b, c}
	if d != nil {
		nodes = append(nodes, d)
		enroll = append(enroll, "--invite", encode(d.key))
	}
	listener, requestID, prefix := "/ip4/127.0.0.1/tcp/0", "deploy", ""
	if r.dep != "" {
		listener, requestID, prefix = r.listen, "renew-"+gen, gen+"-"
		for _, s := range nodes {
			s.fixture = f
		}
	}
	a.start(t, enroll, listener, "")

	manifest := local(t, "paper-index.yaml")
	plan := stageFile(t, filepath.Join(privateDir(t), "plan.hex"), []byte(encode(f.planApproval)), 0600)
	approval := stageFile(t, filepath.Join(privateDir(t), "release.hex"), []byte(encode(f.envelope)), 0600)
	got := requesterCLI(t, a.profile, true, "approve", manifest, plan)
	dep := requesterCLI(t, a.profile, true, "deploy", "--id", requestID, "--digest", got.Plan, "--approval", got.Approval).Deployment
	now := time.Now()
	start, end := now.Add(delay).UnixMilli(), now.Add(duration).UnixMilli()
	lock := []string{"lock-placement", manifest, plan, approval, "--deployment", dep, "--owner", encode(pin.Owner[:]), "--agent", encode(pin.Agent[:]), "--release", encode(pin.Digest[:]), "--release-generation", gen, "--start-ms", strconv.FormatInt(start, 10), "--end-ms", strconv.FormatInt(end, 10)}
	cut := now.Add(handover).UnixMilli()
	if d != nil {
		lock = append(lock, "--handover-ms", strconv.FormatInt(cut, 10))
	}
	members := make([]routing.SelectionMember, len(nodes))
	for i, s := range nodes {
		n := prefix + strconv.Itoa(i+1)
		slot := Slot{Network: pin.Network, Requester: [32]byte(a.key), Provider: [32]byte(s.key), Deployment: dep, Job: "job-" + n, ID: "hold-" + n, Slot: uint32(i + 1), Release: pin.Digest, Agent: pin.Agent, Generation: pin.Generation, StartsMS: start, EndsMS: end, Limits: v.Limits(), WorkerMemoryBytes: 512 << 20, StorageBytes: 4 << 20, TrafficBytesPerSecond: 1 << 20, Privacy: "public", Cancellation: peer.ReleaseRule}
		if d != nil && s == a {
			slot.EndsMS = cut
		} else if s == d {
			slot.Slot, slot.StartsMS = 1, cut
		}
		if i != 0 {
			s.stage(t, slot)
		}
		ep, err := p2p.ReadinessEndpoint(pin.Network, s.contact)
		if err != nil {
			t.Fatal(err)
		}
		members[i] = routing.SelectionMember{Slot: slot, Endpoint: ep}
		lock = append(lock, "--member", slot.Job+","+slot.ID+","+encode(s.key)+","+strings.Join(s.contact.Addrs, ","))
	}

	var digest [32]byte
	var err error
	if d != nil {
		digest, err = routing.SelectHandover(v, dep, [4]routing.SelectionMember(members))
	} else {
		digest, err = routing.SelectPlacement(v, dep, [3]routing.SelectionMember(members))
	}
	if err != nil {
		t.Fatal(err)
	}
	selection := encode(digest[:])
	if resp := requesterCLI(t, a.profile, true, lock...); resp.Selection != selection {
		t.Fatal("wrong placement lock")
	}
	a.reservePlacementCLI(t, dep, selection, d != nil, false)
	previous, err := strconv.ParseUint(a.generation, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	a.stop(t)

	args := a.flags(t, "--request-", b.key, f.envelope)
	genesis, history := f.history(t)
	args = append(args, "--invite", encode(c.key), "--request-history", history, "--request-genesis", genesis, "--request-deployment", dep, "--request-selection", selection, "--request-second-at", b.contact.Addrs[0], "--request-third-at", c.contact.Addrs[0])
	listen := a.contact.Addrs[0]
	if d != nil {
		args = append(args, "--invite", encode(d.key), "--request-clock-error-ms", "40", "--request-standby-at", d.contact.Addrs[0])
	}
	bad := slices.Clone(args)
	bad[len(bad)-1] = "/ip4/127.0.0.1/tcp/1"
	a.start(t, bad, listen, "requester_unavailable")
	if desktopLaunch {
		args = append(args, "--desktop-launch")
	}
	a.start(t, args, listen, "")
	current, err := strconv.ParseUint(a.generation, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	a.denyReservationProfile(t, "desktop", dep, digest[:], current, d != nil, codes.PermissionDenied)
	a.denyReservationProfile(t, "cli", dep, digest[:], previous, d != nil, codes.FailedPrecondition)
	wrong := digest
	wrong[0] ^= 1
	a.reservePlacementCLI(t, dep, encode(wrong[:]), d != nil, false)
	for _, s := range nodes {
		checkProviderActivity(t, s.dir, s.profile, s.generation, "STATE_READY", 0)
	}

	r.dep, r.selection, r.listen, r.members, r.args = dep, selection, listen, members, args
	return r
}

// An uncertain reservation alone says nothing about which provider was
// reached. Check the two durable acceptances before waiting for a pull.
func (run requesterScenario) checkPartialReservation(t *testing.T) {
	t.Helper()
	got := requesterCLI(t, run.a.profile, true, "inspect", run.dep)
	if got.Deployment != run.dep || got.Phase != "pending" || got.Revision != "3" ||
		got.Ready == nil || *got.Ready != 0 || got.Retained == nil || *got.Retained != 0 ||
		got.LaunchState != "" || got.Activation != "" || got.LaunchApproval != "" {
		t.Fatal("expected exactly two durable reservations before staging, observed revision", got.Revision)
	}
}

func TestDaemonRequester(t *testing.T) {
	run := newRequesterScenario(t, false)
	run.closeOwner()
	a, b, c := run.a, run.b, run.c
	dep, selection, listen, members, args := run.dep, run.selection, run.listen, run.members, run.args
	digest, err := hex.DecodeString(selection)
	if err != nil {
		t.Fatal(err)
	}
	// Slot 3 goes offline before the first offer. No receipt is fabricated,
	// and the hybrid and slot 2 remain reserved through requester loss.
	c.stop(t)
	a.reserveCLI(t, dep, selection, false)
	run.checkPartialReservation(t)
	b.awaitStaged(t)
	run.checkPartialReservation(t)
	a.crash(t)
	b.stop(t)
	b.stage(t, members[1].Slot)
	c.stage(t, members[2].Slot)
	a.start(t, args, listen, "")
	receipts := a.reserveCLI(t, dep, selection, true)
	b.awaitStaged(t)
	c.awaitStaged(t)
	for _, s := range []*stageProcess{a, b, c} {
		checkProviderActivity(t, s.dir, s.profile, s.generation, "STATE_READY", 2)
	}
	if got := requesterCLI(t, a.profile, true, "inspect", dep); got.Revision != "4" || got.Phase != "pending" || got.Ready == nil || *got.Ready != 0 || got.Retained == nil || *got.Retained != 0 {
		t.Fatal("receipts must not imply readiness")
	}
	// Disconnect a confirmed member. A local cache hit alone must fail.
	c.stop(t)
	a.reserveCLI(t, dep, selection, false)
	a.stop(t)
	c.stage(t, members[2].Slot)
	a.start(t, args, listen, "")
	if a.reserveCLI(t, dep, selection, true) != receipts {
		t.Fatal("reservation changed on restart")
	}
	if got := requesterCLI(t, a.profile, true, "inspect", dep); got.Revision != "4" {
		t.Fatal("duplicate lease after restart")
	}
	requesterCLI(t, a.profile, true, "cancel", dep)
	requesterCLI(t, a.profile, true, "cancel", dep)
	checkProviderActivity(t, a.dir, a.profile, a.generation, "STATE_DRAINING", 0)
	checkProviderActivity(t, b.dir, b.profile, b.generation, "STATE_READY", 2)
	checkProviderActivity(t, c.dir, c.profile, c.generation, "STATE_READY", 2)
	boot, _ := strconv.ParseUint(a.generation, 10, 64)
	a.denyReservation(t, "cli", dep, digest[:], boot, codes.FailedPrecondition)
	a.stop(t)
	a.start(t, args, listen, "requester_unavailable")
	b.stop(t)
	c.stop(t)
}
