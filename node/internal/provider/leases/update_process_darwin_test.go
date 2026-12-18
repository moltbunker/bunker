//go:build integration && rollback && darwin && cgo

package leases

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

// The candidate is a stopped installation. No live routing profile, owner
// authority or approval to serve is supplied to the diagnostic.
func (s *stageProcess) checkUpdate(t *testing.T, current, rollback, wantFailure string) {
	t.Helper()
	f := s.fixture
	pin, encode := f.pin, hex.EncodeToString
	genesis, history := f.history(t)
	approval := stageFile(t, filepath.Join(privateDir(t), "candidate.hex"), []byte(encode(f.envelope)+"\n"), 0600)
	gen := strconv.FormatUint(pin.Generation, 10)
	args := []string{"check-update", "--profile", s.profile, "--worker-sha256", s.worker,
		"--validator-sha256", s.validator, "--plan", local(t, "paper-index.yaml"), "--owner", encode(pin.Owner[:]),
		"--agent", encode(pin.Agent[:]), "--generation", gen, "--release", encode(pin.Digest[:]),
		"--release-approval", approval, "--genesis", genesis, "--history", history, "--current-release", current}
	kind := "update"
	if rollback != "" {
		kind = "rollback"
		args = append(args, "--rollback-to", rollback)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 22*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, local(t, ".build/bin/bunkerd"), args...)
	var stderr bytes.Buffer
	cmd.Dir, cmd.Env, cmd.WaitDelay, cmd.Stderr = s.dir, []string{}, time.Second, &stderr
	out, err := cmd.Output()
	var failure struct {
		Reason string `json:"reason"`
	}
	if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	if wantFailure != "" {
		if err == nil || len(out) != 0 || json.Unmarshal(stderr.Bytes(), &failure) != nil || failure.Reason != wantFailure {
			t.Fatalf("expected %s, got %q (%v)", wantFailure, failure.Reason, err)
		}
		return
	}
	var row struct {
		Change     string   `json:"change"`
		Generation string   `json:"generation"`
		Current    string   `json:"current_release_sha256"`
		Release    string   `json:"release_sha256"`
		Component  string   `json:"component_sha256"`
		Source     string   `json:"rollback_to"`
		Routes     []string `json:"routes_checked"`
		Activated  *bool    `json:"activated"`
	}
	digest := sha256.Sum256(f.component)
	if err != nil || stderr.Len() != 0 || json.Unmarshal(out, &row) != nil ||
		row.Change != kind || row.Generation != gen || row.Current != current || row.Release != encode(pin.Digest[:]) ||
		row.Source != rollback || row.Component != encode(digest[:]) || row.Activated == nil || *row.Activated ||
		!slices.Equal(row.Routes, []string{"search", "document"}) {
		_ = json.Unmarshal(stderr.Bytes(), &failure)
		t.Fatal("candidate check", kind, failure.Reason, err)
	}
}

func TestDaemonReleaseRollback(t *testing.T) {
	f, approve, closeOwner := fixtureWithOwner(t, true)
	worker, _ := localImage(t, "bunker-worker")
	validator, _ := localImage(t, "bunker-validator")
	prepare := func(f fixtureRelease, approve approveSchedule) requesterScenario {
		t.Helper()
		stage := func() *stageProcess { return newStageProcess(t, f, worker, validator) }
		return requesterScenario{f: f, approve: approve, closeOwner: closeOwner, a: stage(), b: stage(), c: stage()}
	}
	original := f.component
	compact := loadLocal(t, ".build/rollback/paper-index.component.wasm")
	if bytes.Equal(original, compact) {
		t.Fatal("rollback needs distinct builds")
	}
	r := prepare(f, approve)
	base := hex.EncodeToString(f.pin.Digest[:])
	for generation := uint64(2); generation <= 4; generation++ {
		if r.f.pin.Generation != generation || r.f.pin.Owner != f.pin.Owner || r.f.pin.Agent != f.pin.Agent {
			t.Fatal("release chain changed subject or skipped a generation")
		}
		r = r.beginPlacement(t, false, 0, 0, 38*time.Second)
		var read offlineRead
		if generation == 4 {
			read = r.startOfflineReader(t, nil)
		} else {
			read = r.startReplicaReader(t, nil)
		}
		read.query(t, "before", "search", "search", "p002\np003")
		t.Logf("generation %d served from B after verified placement and restart", generation)
		if generation == 4 {
			if read.release == base || !bytes.Equal(r.f.component, original) {
				t.Fatal("rollback must restore the original bytes with a fresh release")
			}
			read.query(t, "restored", "document", "p002", "Encrypted search")
			read.reader.stop(t)
			r.b.stop(t)
			return
		}

		data, source := compact, ""
		if generation == 3 {
			data, source = original, base
		}
		candidate, sign := r.f.successor(r.f, data)
		next := prepare(candidate, sign)
		if source == "" {
			// Both executable hashes match the files. Swapping the two trusted
			// programs makes the isolated validation protocol fail.
			swap := func(path, name string) string {
				t.Helper()
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return stageFile(t, filepath.Join(privateDir(t), name), data, 0500)
			}
			bad := newStageProcess(t, candidate, swap(validator, "bunker-worker"), swap(worker, "bunker-validator"))
			bad.checkUpdate(t, read.release, "", "paper_unavailable")
		} else {
			next.a.checkUpdate(t, read.release, "", "update_rejected")
		}
		read.query(t, "after-denial", "document", "p002", "Encrypted search")
		next.a.checkUpdate(t, read.release, source, "")
		read.query(t, "after-canary", "search", "search", "p002\np003")
		t.Logf("generation %d survived denied and successful candidate checks", generation)
		read.reader.stop(t)
		r.b.stop(t)
		// Owner signatures forbid overlapping leases, even for stopped nodes.
		end := time.UnixMilli(r.members[0].Slot.EndsMS)
		select {
		case <-time.After(time.Until(end)):
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
		r = next
	}
}
