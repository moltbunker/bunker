//go:build darwin || linux

package storage

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

func TestHandoverLockNeedsBothServiceWindows(t *testing.T) {
	ctx := t.Context()
	s, p, original, _ := handoverFixture(t)
	h := original[0].Slot.EndsMS
	before := stagingClock(t, s)
	for _, width := range []int64{1, 2} {
		for _, index := range []int{0, 1, 2, 3} {
			m := original
			if index == 0 {
				m[0].Slot.StartsMS = h - width
			} else {
				m[index].Slot.EndsMS = h + width
			}
			if _, err := routing.SelectHandover(p.v, p.deployment, m); err != nil {
				t.Fatal("historical selection no longer recognized", err)
			}
			got, err := s.LockHandover(ctx, p.caller, p.deployment, p.v, p.approval, m)
			if got != ([32]byte{}) || !errors.Is(err, ErrIntentConflict) || stagingClock(t, s) != before {
				t.Fatalf("unusable lock changed state (member %d, width %d): %v", index, width, err)
			}
		}
	}
	// All IDs remain available for the shortest structurally valid lock.
	m := original
	m[0].Slot.StartsMS, m[3].Slot.EndsMS = h-3, h+3
	want, err := routing.SelectHandover(p.v, p.deployment, m)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.LockHandover(ctx, p.caller, p.deployment, p.v, p.approval, m); err != nil || got != want {
		t.Fatal("rejected minimum viable interval", err)
	}
}

func TestHandoverLockAfterWriterWait(t *testing.T) {
	for _, mode := range []string{"new lock", "exact retry"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
				defer cancel()
				s, p, m, _ := handoverFixture(t)
				h := time.Now().Add(time.Second).UnixMilli()
				m[0].Slot.EndsMS, m[3].Slot.StartsMS = h, h
				lock := func() ([32]byte, error) { return s.LockHandover(ctx, p.caller, p.deployment, p.v, p.approval, m) }
				want, err := routing.SelectHandover(p.v, p.deployment, m)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "exact retry" {
					if got, err := lock(); err != nil || got != want {
						t.Fatal("initial lock", err)
					}
				}
				before := stagingClock(t, s)
				tx, err := s.db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				waits := s.db.Stats().WaitCount
				type result struct {
					pin [32]byte
					err error
				}
				done := make(chan result, 1)
				go func() {
					pin, err := lock()
					done <- result{pin, err}
				}()
				synctest.Wait()
				if s.db.Stats().WaitCount <= waits {
					t.Fatal("lock did not wait for SQLite")
				}
				// The caller started with a second left. At transaction
				// admission the final two milliseconds no longer suffice.
				time.Sleep(998 * time.Millisecond)
				if err := tx.Rollback(); err != nil {
					t.Fatal(err)
				}
				got := <-done
				if mode == "exact retry" {
					if got.err != nil || got.pin != want {
						t.Fatal("exact retry blocked", got.err)
					}
					if saved, err := s.LoadHandover(ctx, p.deployment, want, p.v); err != nil || saved != m {
						t.Fatal("lost prior lock", err)
					}
					return
				}
				if !errors.Is(got.err, ErrIntentConflict) || got.pin != ([32]byte{}) || stagingClock(t, s) != before {
					t.Fatal("late lock advanced state", got.err)
				}
				q := statedb.New(s.db)
				if _, err := q.GetSelection(ctx, p.deployment); !errors.Is(err, sql.ErrNoRows) {
					t.Fatal("retained late lock", err)
				}
				if slots, err := q.SelectionSlots(ctx, p.deployment); err != nil || len(slots) != 0 {
					t.Fatal("held lease IDs after rejected lock", err)
				}
			})
		})
	}
}
