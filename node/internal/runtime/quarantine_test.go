package runtime

import (
	"crypto/sha256"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/testkit"
)

func TestQuarantineExpiryAndScope(t *testing.T) {
	clock := testkit.NewClock(time.Unix(1_800_000_000, 0))
	q := quarantine{clock: clock}
	key := workloadKey{sha256.Sum256([]byte("a")), sha256.Sum256([]byte("x"))}
	record := func(k workloadKey, status outcome) {
		t.Helper()
		if err := q.begin(k); err != nil {
			t.Fatal(err)
		}
		q.finish(k, status)
	}
	record(key, violation)
	record(key, violation)
	record(key, healthy)
	record(key, violation)
	record(key, violation)
	clock.Advance(quarantineWindow)
	record(key, violation)
	record(key, neutral)
	record(key, violation)
	if err := q.begin(key); err != nil {
		t.Fatal(err)
	}
	record(key, violation)
	q.finish(key, healthy) // Concurrent success cannot undo a new quarantine.
	for _, step := range []time.Duration{0, -time.Minute, time.Minute + quarantineWindow - time.Nanosecond} {
		clock.Advance(step)
		if err := q.begin(key); !errors.Is(err, ErrQuarantine) {
			t.Fatalf("unexpected early release after %s", step)
		}
	}
	record(workloadKey{key.workload, sha256.Sum256([]byte("y"))}, healthy)
	record(workloadKey{sha256.Sum256([]byte("b")), key.component}, healthy)
	clock.Advance(time.Nanosecond)
	record(key, healthy)
	if len(q.entries) != 0 {
		t.Fatal("stale tracking entries")
	}
}

func TestQuarantineBounded(t *testing.T) {
	clock := testkit.NewClock(time.Unix(1_800_000_000, 0))
	q := quarantine{clock: clock}
	key := func(i int) workloadKey {
		return workloadKey{sha256.Sum256([]byte("a")), sha256.Sum256([]byte(strconv.Itoa(i)))}
	}
	for i := range trackedWorkloads {
		for range quarantineThreshold {
			if err := q.begin(key(i)); err != nil {
				t.Fatal(err)
			}
			q.finish(key(i), violation)
		}
	}
	if !errors.Is(q.begin(key(trackedWorkloads)), ErrTracking) || !errors.Is(q.begin(key(0)), ErrQuarantine) {
		t.Fatal("tracker exceeded capacity or evicted a live ban")
	}
	clock.Advance(quarantineWindow)
	if err := q.begin(key(trackedWorkloads)); err != nil {
		t.Fatal(err)
	}
	q.finish(key(trackedWorkloads), healthy)
	if len(q.entries) != 0 {
		t.Fatal("expired entries were retained")
	}
}

func TestQuarantineConcurrent(t *testing.T) {
	var q quarantine
	k := workloadKey{sha256.Sum256([]byte("a")), sha256.Sum256([]byte("x"))}
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			if err := q.begin(k); err == nil {
				q.finish(k, violation)
			} else if !errors.Is(err, ErrQuarantine) {
				t.Errorf("unexpected denial %v", err)
			}
		})
	}
	wg.Wait()
	if !errors.Is(q.begin(k), ErrQuarantine) || q.entries[k].active != 0 || q.entries[k].count != quarantineThreshold {
		t.Fatal("racing failures evaded quarantine or leaked a reservation")
	}
}
