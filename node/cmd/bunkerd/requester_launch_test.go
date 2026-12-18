package main

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/routing"
)

func TestCandidateDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		available               int
		timeout, cancelAt, want time.Duration
	}{
		{"all", 3, 10 * time.Second, 0, 100 * time.Millisecond},
		{"slow-third", 2, 10 * time.Second, 0, 1600 * time.Millisecond},
		{"missing-quorum", 1, 10 * time.Second, 0, 9500 * time.Millisecond},
		{"tight-budget", 2, time.Second, 0, 500 * time.Millisecond},
		{"cancel", 2, time.Second, 200 * time.Millisecond, 200 * time.Millisecond},
		{"no-time", 0, 200 * time.Millisecond, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				ctx, cancel := context.WithTimeout(t.Context(), tc.timeout)
				defer cancel()
				if tc.cancelAt > 0 {
					time.AfterFunc(tc.cancelAt, cancel)
				}
				var exited atomic.Int32
				got := probeCandidates(ctx, func(c context.Context, i int) routing.Observation {
					defer exited.Add(1)
					if i >= tc.available {
						<-c.Done()
						return routing.Observation{}
					}
					time.Sleep(100 * time.Millisecond)
					return routing.Observation{Signed: []byte{byte(i + 1)}}
				})
				if elapsed := time.Since(start); elapsed != tc.want || (tc.want > 0 && exited.Load() != 3) || (tc.want == 0 && exited.Load() != 0) {
					t.Fatalf("elapsed %v joined %d", elapsed, exited.Load())
				}
				for i, claim := range got {
					if (len(claim.Signed) > 0) != (i < tc.available) {
						t.Fatalf("incorrect candidate %d", i)
					}
				}
			})
		})
	}
}
