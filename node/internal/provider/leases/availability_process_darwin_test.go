//go:build integration && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// This assertion surface models only the JSON emitted by the real CLI.
// A new field (especially a contact, an input, or a reply) requires review.
type availabilityRow struct {
	RequestID  string `json:"request_id"`
	Generation string
	Release    string `json:"release_sha256"`
	Activation string `json:"activation_sha256"`
	Observed   int64  `json:"observed_ms,string"`
	Estimate   int64  `json:"estimate_ms,string"`
	Issued     int64  `json:"issued_ms,string"`
	Handover   int64  `json:"handover_ms,string"`
	Expires    int64  `json:"expires_ms,string"`
	Skew       int64  `json:"clock_error_ms,string"`
	Cutoff     int64  `json:"cutoff_ms,string"`
	Eligible   []string
	Window     string
	Reader     *struct {
		Seeds, Quarantined, Deferred []string
		EligibleSeeds                []string `json:"eligible_seeds"`
		Last                         *struct {
			Completed                     int64 `json:"completed_ms,string"`
			Lookups, Queries              []string
			Directory, Responder, Outcome string
		}
	}
	Standby *struct {
		Stage     string
		Sources   []string
		Verified  *int64 `json:"verified_ms,string"`
		Exhausted bool
	}
}

func (s *stageProcess) runAvailability(t *testing.T, standby bool, generation string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	args := []string{"availability", "--profile", s.profile, "--generation", generation}
	if standby {
		args = append(args, "--standby")
	}
	cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunker"), args...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = s.dir, []string{}, time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil || len(out) > 2048 {
		t.Fatal("availability exceeded control limits", ctx.Err())
	}
	return out, err
}

func (s *stageProcess) denyAvailability(t *testing.T, standby bool, generation string) {
	t.Helper()
	out, err := s.runAvailability(t, standby, generation)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 {
		t.Fatal("unbound observation disclosed", err)
	}
}

func (s *stageProcess) availability(t *testing.T, standby bool, release, activation string, cut, end int64) availabilityRow {
	t.Helper()
	out, err := s.runAvailability(t, standby, s.generation)
	var a availabilityRow
	if err != nil {
		t.Fatal("availability CLI failed", standby, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(out))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&a); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		t.Fatal("availability JSON", err)
	}
	if a.Generation != s.generation || a.RequestID == "" || a.Release != release || a.Activation != activation ||
		a.Handover != cut || a.Expires != end || a.Skew != 40 || a.Cutoff != end-40 || a.Issued <= 0 || a.Observed < a.Issued ||
		a.Estimate < a.Issued || (a.Reader != nil) == standby || (a.Standby != nil) != standby {
		t.Fatal("wrong schedule, boot or role in CLI observation")
	}
	return a
}

func availabilityDesktop(t *testing.T) bool {
	return t.Name() == "TestDaemonStandbyService" && os.Getenv("BUNKER_TEST_AVAILABILITY_DESKTOP") == "1"
}

// A fresh desktop attaches to the exact reading profile. Compare stable
// fields with the real CLI, excluding the request ID and advancing clocks.
func (s *stageProcess) checkAvailabilityDesktop(t *testing.T, a availabilityRow) {
	t.Helper()
	fields := []string{a.Generation, a.Release, a.Activation, a.Window, names(a.Eligible),
		fmt.Sprint(a.Handover), fmt.Sprint(a.Cutoff), fmt.Sprint(a.Expires)}
	role := "reader"
	if d := a.Standby; d != nil {
		role = "standby"
		fields = append(fields, d.Stage, names(d.Sources), fmt.Sprint(*d.Verified), fmt.Sprint(d.Exhausted))
	} else {
		last := a.Reader.Last
		fields = append(fields, names(a.Reader.Seeds), names(a.Reader.EligibleSeeds), names(a.Reader.Quarantined), names(a.Reader.Deferred), last.Outcome,
			last.Responder, last.Directory, names(last.Lookups), names(last.Queries), fmt.Sprint(last.Completed))
	}
	expected := sha256.Sum256([]byte(strings.Join(fields, "\n")))
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "apps/desktop/tests/electron.mjs", "--availability", "--capture")
	cmd.Dir, cmd.WaitDelay = local(t, "."), time.Second
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "BUNKER_TEST_PROVIDER_PROFILE=" + s.profile,
		"BUNKER_TEST_AVAILABILITY_ROLE=" + role, "BUNKER_TEST_AVAILABILITY_EXPECTED=" + hex.EncodeToString(expected[:])}
	var failure stageLog
	cmd.Stderr = &failure
	if err := cmd.Run(); err != nil {
		for _, name := range []string{
			"Missing paired availability", "Desktop availability differs from CLI", "Missing launch views",
			"Missing availability state", "Old evidence after suspend", "No availability after resume",
			"Availability overflow at minimum width", "Expected a matching disposable", "AssertionError",
			"Review screen did not settle", "No renderer confirmation", "No rendered daemon status", "Unexpected bridge",
		} {
			if bytes.Contains(failure.data, []byte(name)) {
				t.Fatal(role, name, err)
			}
		}
		t.Fatal(role, "desktop availability", err)
	}
	t.Log(role, "matched CLI after cache recovery and refreshed on simulated wake")
}

func names(mask []string) string { return strings.Join(mask, "") }

func (a availabilityRow) checkSeeds(t *testing.T, seeds, eligible string) {
	t.Helper()
	if a.Reader == nil || names(a.Reader.Seeds) != seeds || names(a.Reader.EligibleSeeds) != eligible {
		t.Fatal("incorrect reader scope or eligibility", seeds, eligible)
	}
}

func (a availabilityRow) checkRead(t *testing.T, outcome, lookups, queries, peer string) {
	t.Helper()
	last := a.Reader.Last
	if last == nil || last.Completed <= 0 || last.Completed > a.Observed || last.Outcome != outcome ||
		names(last.Lookups) != lookups || names(last.Queries) != queries || last.Directory != peer || last.Responder != peer {
		t.Fatalf("expected %s via %s, got %+v", outcome, peer, last)
	}
}

func (a availabilityRow) checkStage(t *testing.T, stage, sources string, verified, exhausted bool) {
	t.Helper()
	d := a.Standby
	if d == nil || d.Stage != stage || names(d.Sources) != sources || (d.Verified != nil) != verified ||
		d.Verified != nil && (*d.Verified <= 0 || *d.Verified > a.Observed) || d.Exhausted != exhausted {
		t.Fatalf("expected %s, got %+v", stage, d)
	}
}

func waitForSchedule(t *testing.T, until time.Time) {
	t.Helper()
	select {
	case <-t.Context().Done():
		t.Fatal("canceled waiting for schedule")
	case <-time.After(time.Until(until)):
	}
}

func checkPublishedExpiry(t *testing.T, report func(bool) availabilityRow, query func(string, string, string, string), end time.Time) {
	t.Helper()
	query("live", "search", "search", "p002\np003")
	before := report(false)
	before.checkRead(t, "answered", "D", "D", "D")
	d := report(true)
	d.checkStage(t, "published", "", true, false)
	waitForSchedule(t, end.Add(150*time.Millisecond))
	query("expired", "search", "search", "")
	after := report(false)
	after.checkSeeds(t, "D", "")
	after.checkRead(t, "answered", "D", "D", "D")
	expired := report(true)
	expired.checkStage(t, "unavailable", "", true, false)
	if after.Window != "expired" || expired.Window != "expired" || len(after.Eligible) != 0 ||
		len(expired.Eligible) != 0 || *expired.Standby.Verified != *d.Standby.Verified ||
		after.Reader.Last.Completed != before.Reader.Last.Completed {
		t.Fatal("expired published standby retained authority or changed historical evidence")
	}
	t.Log("expiry stopped routing to a published standby with a verified copy")
}

func checkPartition(t *testing.T, report func(bool) availabilityRow, query func(string, string, string, string), cut, end time.Time) {
	t.Helper()
	until := time.Now().Add(10 * time.Second)
	for {
		a := report(true)
		if a.Standby.Stage == "waiting_sources" {
			a.checkStage(t, "waiting_sources", "BC", false, true)
			break
		}
		if a.Standby.Stage != "fetching" || !time.Now().Before(until) {
			t.Fatal("no exhaustion result", a.Standby.Stage)
		}
		waitForSchedule(t, time.Now().Add(150*time.Millisecond))
	}
	query("lost", "search", "search", "")
	early := report(false)
	early.checkSeeds(t, "BD", "B")
	early.checkRead(t, "unavailable", "B", "", "")
	t.Log("D exhausted both invited sources before handover, with no verified copy")
	waitForSchedule(t, cut.Add(150*time.Millisecond))
	query("during", "search", "search", "")
	late := report(false)
	late.checkSeeds(t, "BD", "BD")
	late.checkRead(t, "unavailable", "BD", "", "")
	report(true).checkStage(t, "waiting_sources", "BC", false, true)
	waitForSchedule(t, end.Add(150*time.Millisecond))
	query("expired", "search", "search", "")
	expired := report(false)
	expired.checkSeeds(t, "BD", "")
	if expired.Window != "expired" || len(expired.Eligible) != 0 || expired.Reader.Last == nil ||
		expired.Reader.Last.Completed != late.Reader.Last.Completed {
		t.Fatal("expired read routed or lost historical evidence")
	}
	d := report(true)
	if d.Window != "expired" || len(d.Eligible) != 0 {
		t.Fatal("expired standby reported active")
	}
	d.checkStage(t, "unavailable", "BC", false, true)
	t.Log("expired schedule stopped routing independently of source exhaustion")
}
