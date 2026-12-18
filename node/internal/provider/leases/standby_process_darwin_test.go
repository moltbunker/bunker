//go:build integration && darwin && cgo

package leases

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
)

func (s *stageProcess) awaitStandbyEvent(t *testing.T, name string, deadline time.Time, cached bool) time.Time {
	t.Helper()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for {
		select {
		case event := <-s.running.standby:
			// A cached boot can also report its existing retained copy.
			if cached && event.name == "standby_retained" {
				cached = false
				continue
			}
			if event.name != name || !event.observed.Before(deadline) {
				t.Fatal("unexpected standby transition", event.name, "waiting for", name)
			}
			return event.observed
		case <-s.running.done:
			t.Fatal("standby stopped before", name)
		case <-timer.C:
			t.Fatal("standby timeout waiting for", name)
		case <-t.Context().Done():
			t.Fatal("standby test canceled")
		}
	}
}

// A separate daemon creates this identity. Supply only the pinned public
// history, approvals and invited addresses to its reader on the next boot.
func (s *stageProcess) startStandbyReader(t *testing.T, f fixtureRelease, activation string, signed []byte, seeds ...*stageProcess) {
	t.Helper()
	s.startScheduledReader(t, f, activation, signed, "", "", seeds...)
}

func (s *stageProcess) startScheduledReader(t *testing.T, f fixtureRelease, activation string, signed []byte, deployment, selection string, seeds ...*stageProcess) {
	t.Helper()
	encode := hex.EncodeToString
	record := func(name string, raw []byte) string {
		return stageFile(t, filepath.Join(s.dir, s.generation+"-"+name), []byte(encode(raw)+"\n"), 0600)
	}
	pin := f.pin
	genesis, history := f.history(t)
	args := []string{"--network", pin.Network, "--reader-clock-error-ms", "40",
		"--reader-plan", local(t, "paper-index.yaml"), "--reader-owner", encode(pin.Owner[:]),
		"--reader-agent", encode(pin.Agent[:]), "--reader-generation", strconv.FormatUint(pin.Generation, 10),
		"--reader-release", encode(pin.Digest[:]), "--reader-release-approval", record("release.hex", f.envelope),
		"--reader-activation", activation,
		"--reader-genesis", genesis, "--reader-history", history}
	if deployment != "" {
		args = append(args, "--reader-rejoin-deployment", deployment, "--reader-rejoin-selection", selection)
	} else {
		args = append(args, "--reader-activation-approval", record("activation.hex", signed))
	}
	if availabilityDesktop(t) {
		args = append(args, "--desktop-availability")
	}
	for _, seed := range seeds {
		key := encode(seed.key)
		args = append(args, "--invite", key, "--reader-seed", key+"@"+seed.contact.Addrs[0])
	}
	listen := "/ip4/127.0.0.1/tcp/0"
	if len(s.contact.Addrs) > 0 {
		listen = s.contact.Addrs[0]
	}
	s.start(t, args, listen, "")
}

// TestDaemonStandbyService uses normal CLI inputs and disposable daemon
// profiles throughout. No test process opens the journals or starts a
// provider's serving handler on its behalf.
func TestDaemonStandbyService(t *testing.T) {
	runStandbyService(t, "C")
}

func TestDaemonAvailability(t *testing.T) {
	t.Run("B", func(t *testing.T) { runStandbyService(t, "B") })
	t.Run("neither", func(t *testing.T) { runStandbyService(t, "") })
}

func runStandbyService(t *testing.T, survivor string) {
	t.Helper()
	dir := privateDir(t)
	reader := &stageProcess{dir: dir, profile: filepath.Join(dir, "client")}
	reader.start(t, nil, "", "")
	reader.stop(t)

	const handover = 55 * time.Second
	duration := 3 * time.Minute
	switch survivor {
	case "":
		duration = handover + 13*time.Second
	case "B":
		// Allow both profiles to restart before testing a published
		// standby's expiry separately from the empty-cache case.
		duration = handover + 35*time.Second
	}
	r := newRequesterPlacementUntil(t, false, 0, handover, duration)
	a, b, c, d := r.a, r.b, r.c, r.d
	cut := time.UnixMilli(r.members[3].Slot.StartsMS)
	const skew = 40 * time.Millisecond
	a.reservePlacementCLI(t, r.dep, r.selection, true, true)
	b.awaitStaged(t)
	c.awaitStaged(t)
	launch := r.launchPlacementCLI(t, true, true, r.selection, "", nil)
	raw, err := hex.DecodeString(launch.Activation)
	if err != nil || len(raw) != 32 || launch.RecoveryOnly {
		t.Fatal("invalid first handover decision")
	}
	digest := [32]byte(raw)
	packet, err := hex.DecodeString(launch.Packet)
	if err != nil {
		t.Fatal("invalid handover packet")
	}
	signed := r.approve(true, digest, packet)
	r.closeOwner()
	r.launchPlacementCLI(t, true, true, r.selection, launch.Activation, signed)
	a.stop(t)
	b.stop(t)
	c.stop(t)
	d.stop(t)

	encode := hex.EncodeToString
	listing := p2p.PaperListing{Release: r.f.envelope, Activation: signed, Contacts: []p2p.Contact{a.contact, b.contact, c.contact, d.contact}}
	standbyID := r.members[3].Slot.ID
	for i, source := range []*stageProcess{b, c} {
		flags := source.resumeFlags(t, listing, digest, reader.key, r.members[i+1].Slot.ID, "", true)
		flags = append(flags, "--invite", encode(d.key), "--resume-clock-error-ms", "40", "--resume-supply-standby", standbyID)
		source.start(t, flags, source.contact.Addrs[0], "")
	}
	// Repeat with B alone, C alone, and neither. The decision and two
	// original retention claims cannot guarantee a successful transfer.
	source := c
	if survivor != "B" {
		b.stop(t)
	}
	if survivor != "C" {
		c.stop(t)
		source = b
	}
	flags := d.resumeFlags(t, listing, digest, b.key, standbyID, "", true)
	flags = append(flags, "--invite", encode(c.key), "--invite", encode(reader.key), "--resume-clock-error-ms", "40")
	d.start(t, flags, d.contact.Addrs[0], "")
	if survivor != "" {
		d.awaitStandbyEvent(t, "standby_retained", cut.Add(-skew), false)
	}

	// Keep the same reader process across handover and cache recovery.
	// D is the first configured seed, so the reader must skip it early.
	reader.startStandbyReader(t, r.f, launch.Activation, signed, d, source)
	release := encode(r.f.pin.Digest[:])
	uri := "bunker://" + encode(r.f.pin.Agent[:]) + "/paper-index@" + release
	runQuery := func(id, route, input, want, wantFailure string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), "query-public", uri, route, input,
			"--profile", reader.profile, "--generation", reader.generation, "--activation", launch.Activation,
			"--public", "--id", id, "--timeout", "10s")
		cmd.Dir, cmd.Env, cmd.WaitDelay = dir, []string{}, time.Second
		out, err := cmd.Output()
		if wantFailure != "" {
			var exit *exec.ExitError
			if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 ||
				string(exit.Stderr) != wantFailure+"\n" {
				t.Fatal("unexpected public read failure", id, err)
			}
			return
		}
		var row map[string]string
		if err != nil || ctx.Err() != nil || json.Unmarshal(out, &row) != nil || len(row) != 5 ||
			row["request_id"] != id || row["generation"] != reader.generation || row["release_sha256"] != release ||
			row["activation_sha256"] != launch.Activation || row["reply"] != want {
			t.Fatal("unexpected public read", id, err)
		}
	}
	query := func(id, route, input, want string) {
		t.Helper()
		if want == "" {
			runQuery(id, route, input, "", "control precondition failed")
			return
		}
		runQuery(id, route, input, want, "")
	}
	end := r.members[3].Slot.EndsMS
	report := func(standby bool) availabilityRow {
		t.Helper()
		s := reader
		if standby {
			s = d
		}
		return s.availability(t, standby, release, launch.Activation, cut.UnixMilli(), end)
	}
	initial := report(false)
	if initial.Reader.Last != nil || initial.Window != "eligible" || names(initial.Eligible) != "ABC" {
		t.Fatal("fresh reader reported a result or wrong schedule")
	}
	if survivor == "" {
		checkPartition(t, report, query, cut, time.UnixMilli(end))
		reader.stop(t)
		d.stop(t)
		return
	}
	initial.checkSeeds(t, survivor+"D", survivor)
	report(true).checkStage(t, "retained", "BC", true, false)
	query("before", "search", "search", "p002\np003")
	before := report(false)
	before.checkRead(t, "answered", survivor, survivor, survivor)
	source.stop(t)
	query("early", "search", "search", "")
	gap := report(false)
	gap.checkRead(t, "unavailable", survivor, "", "")
	report(true).checkStage(t, "retained", "BC", true, false)
	if !time.Now().Before(cut.Add(-skew)) {
		t.Fatal("missed early standby refusal window")
	}
	t.Log("reader reached", survivor, "while D retained its copy, then lost service when the last eligible source stopped")

	// No command, new approval or original provider participates at H.
	observed := d.awaitStandbyEvent(t, "standby_serving", cut.Add(25*time.Second), false)
	if observed.Before(cut.Add(skew)) {
		t.Fatal("standby began serving before its safe interval")
	}
	after := report(false)
	after.checkSeeds(t, survivor+"D", survivor+"D")
	after.checkRead(t, "unavailable", survivor, "", "")
	if names(after.Eligible) != "BCD" || after.Reader.Last.Completed != gap.Reader.Last.Completed {
		t.Fatal("time-based switch changed a historical observation")
	}
	report(true).checkStage(t, "published", "BC", true, false)
	query("after", "document", "p002", "Encrypted search")
	report(false).checkRead(t, "answered", "D", "D", "D")
	oldBoot := d.generation
	d.stop(t)

	// Reopen only the retained component and signed checkpoint. Neither
	// source is invited or running, and --activate-staged is absent.
	flags = d.resumeFlags(t, listing, digest, reader.key, "", "", true)
	flags = append(flags, "--resume-clock-error-ms", "40")
	if survivor == "C" {
		flags = append(flags, "--invite", encode(a.key))
	}
	if availabilityDesktop(t) {
		flags = append(flags, "--desktop-availability")
	}
	bootMS := time.Now().UnixMilli()
	d.start(t, flags, d.contact.Addrs[0], "")
	d.awaitStandbyEvent(t, "standby_serving", time.Now().Add(25*time.Second), true)
	d.denyAvailability(t, true, oldBoot)
	d.denyAvailability(t, false, d.generation)
	reader.denyAvailability(t, true, reader.generation)
	cached := report(true)
	cached.checkStage(t, "published", "", true, false)
	if *cached.Standby.Verified < bootMS {
		t.Fatal("cached boot reused an earlier verification")
	}
	query("cached", "search", "search", "p002\np003")
	answer := report(false)
	answer.checkRead(t, "answered", "D", "D", "D")
	if availabilityDesktop(t) {
		d.checkAvailabilityDesktop(t, cached)
		reader.checkAvailabilityDesktop(t, answer)
	}
	reader.stop(t)
	reader.startStandbyReader(t, r.f, launch.Activation, signed, d)
	reopened := report(false)
	reopened.checkSeeds(t, "D", "D")
	if reopened.Reader.Last != nil {
		t.Fatal("reader carried a response into another boot")
	}
	runQuery("absent", "document", "p999", "", "control resource not found")
	missing := report(false)
	missing.checkRead(t, "missing", "D", "D", "D")
	if survivor == "B" {
		checkPublishedExpiry(t, report, query, time.UnixMilli(end))
	}
	reader.stop(t)
	if survivor == "C" {
		// A has its old signed route and launch, but no live slot. Reuse
		// its profile, reject a serving restart and let it query D despite
		// a stale B seed. No approval file or owner process supplies a route.
		flags := a.resumeFlags(t, listing, digest, d.key, "", r.selection, false)
		flags = append(flags, "--resume-clock-error-ms", "40")
		a.start(t, flags, a.contact.Addrs[0], "provider_resume_unavailable")
		reader = a
		reader.startScheduledReader(t, r.f, launch.Activation, nil, r.dep, r.selection, b, d)
		rejoined := report(false)
		if names(rejoined.Eligible) != "BCD" || rejoined.Reader.Last != nil {
			t.Fatal("returning requester retained stale eligibility or result")
		}
		rejoined.checkSeeds(t, "BD", "BD")
		query("rejoin", "search", "search", "p002\np003")
		report(false).checkRead(t, "answered", "BD", "D", "D")
		report(true).checkStage(t, "published", "", true, false)
		reader.stop(t)
		t.Log("A returned as reader through D after stale B, without reviving its lease")
	}
	d.stop(t)
}
