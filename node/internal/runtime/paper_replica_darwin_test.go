//go:build integration && darwin && cgo

package runtime

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
)

func TestPaperReplicaInstallation(t *testing.T) {
	w := testWorker(t)
	path := hardenFixture(t, "target/debug/bunker-validator")
	binary, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	reference, err := os.ReadFile(localFile(t, "target/paper-index.component.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	s := testCapacity(t)
	r := NewPaperReplica(w.image.binary, w.image.pin, w.image.scratch, s)
	v := NewPaperValidator(path, sha256.Sum256(binary), w.image.scratch, s)
	check := func(data []byte, want error) {
		t.Helper()
		err := r.CheckInstallation(t.Context(), s, v, referencePaperLimits(), workerReservation, data)
		if !errors.Is(err, want) {
			t.Fatalf("installation returned %v, want %v", err, want)
		}
		if len(r.runner.slots) != 0 {
			t.Fatal("installation retained a shared query slot")
		}
		verifyReaped(t, &r.runner.worker, s)
	}
	altered := bytes.Clone(reference)
	altered[len(altered)-1] ^= 1
	check(altered, ErrInvocation)
	v.image.pin[0] ^= 1
	check(reference, ErrExecutable)
	v.image.pin[0] ^= 1
	r.runner.worker.image.pin[0] ^= 1
	check(reference, ErrExecutable)
	r.runner.worker.image.pin[0] ^= 1
	check(reference, nil)

	// A repeated check must not get a fresh workload identity or bypass
	// quarantine on the replica's own supervisor.
	history := &r.runner.worker.history
	key := workloadKey{r.runner.installation, sha256.Sum256(reference)}
	for range quarantineThreshold {
		if err := history.begin(key); err != nil {
			t.Fatal(err)
		}
		history.finish(key, violation)
	}
	check(reference, ErrQuarantine)
	s.Drain()
	check(reference, scheduler.ErrCapacity)
}

func TestPaperReplicaLiveRelease(t *testing.T) {
	ctx := t.Context()
	s := testCapacity(t)
	data, err := os.ReadFile(localFile(t, "target/paper-index.component.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	v := probeRelease(t, data, now)
	r := NewPaperReplica(localFile(t, "target/debug/bunker-worker"), [32]byte{}, scratch(t), s)
	deny := func(release release.Verified, component []byte, route string, input []byte, want error) {
		t.Helper()
		out, err := r.Query(ctx, s, release, component, route, input)
		if out != nil || !errors.Is(err, want) {
			t.Fatalf("returned %v, want %v", err, want)
		}
		verifyReaped(t, &r.runner.worker, s)
	}
	for _, at := range []time.Time{now.Add(time.Hour), now.Add(-time.Hour)} {
		deny(probeRelease(t, data, at), data, "document", []byte("p002"), release.ErrInvalid)
	}
	altered := bytes.Clone(data)
	altered[len(altered)-1] ^= 1
	deny(v, altered, "search", nil, release.ErrInvalid)
	deny(v, data[1:], "search", nil, release.ErrInvalid)
	for _, route := range []string{"", "control", "/bunker/research/reserve-lease/1.0.0", "Search", "document"} {
		deny(v, data, route, []byte("p002\n"), paper.ErrInput)
	}
	deny(v, data, "search", []byte{0xff}, paper.ErrInput)
	for range cap(r.runner.slots) {
		r.runner.slots <- struct{}{}
	}
	deny(v, data, "search", nil, paper.ErrBusy)
	for range cap(r.runner.slots) {
		<-r.runner.slots
	}
	deny(v, data, "search", nil, ErrExecutable)
	s.Drain()
	deny(v, data, "search", nil, scheduler.ErrPaused)
	if len(r.runner.slots) != 0 {
		t.Fatal("failed launch retained a query slot")
	}
}

// Exercise the isolated native process with the SDK's real public component.
// Reservations here simulate a busy provider, separate from lease authority.
func TestPaperReplicaReferenceWorker(t *testing.T) {
	ctx := t.Context()
	w := testWorker(t)
	data, err := os.ReadFile(localFile(t, "target/paper-index.component.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(localFile(t, "tests/fixtures/papers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var queries []struct{ Route, Input, Reply, Failure string }
	if err := json.Unmarshal(body, &queries); err != nil {
		t.Fatal(err)
	}
	if len(queries) == 0 {
		t.Fatal("missing golden answers")
	}
	v := probeRelease(t, data, time.Now())
	s := testCapacity(t)
	r := NewPaperReplica(w.image.binary, w.image.pin, w.image.scratch, s)
	hold := func(id string) *scheduler.Reservation {
		t.Helper()
		slot, err := s.Reserve(ctx, scheduler.Job{ID: id, MemoryBytes: workerReservation, StorageBytes: 1})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(slot.Release)
		return slot
	}
	lease := hold("lease")
	before := s.Stats()
	occupied := hold("other")
	got, err := r.Query(ctx, s, v, data, "search", nil)
	if got != nil || !errors.Is(err, scheduler.ErrCapacity) {
		t.Fatalf("launched without a spare slot: %v", err)
	}
	occupied.Release()
	for _, q := range queries {
		out, err := r.Query(ctx, s, v, data, q.Route, []byte(q.Input))
		switch {
		case !paper.ValidInput(q.Route, []byte(q.Input)):
			if out != nil || !errors.Is(err, paper.ErrInput) {
				t.Fatalf("unrecognized route: %v", err)
			}
		case q.Failure == "unsupported":
			if out != nil || !errors.Is(err, paper.ErrMissing) {
				t.Fatalf("missing document: %v", err)
			}
		default:
			if err != nil || out == nil || string(out) != q.Reply {
				t.Fatalf("wrong %s answer: %q, %v", q.Route, out, err)
			}
			clear(out)
		}
		if s.Stats() != before || len(r.runner.slots) != 0 {
			t.Fatal("borrowed lease capacity or leaked a query slot")
		}
	}
	lease.Release()
	verifyReaped(t, &r.runner.worker, s)
}
