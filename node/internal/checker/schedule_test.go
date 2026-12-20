//go:build darwin || linux

package checker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestCheckerScheduleLimits(t *testing.T) {
	for _, s := range []Schedule{{1, 0}, {2, time.Second}, {2, 59 * time.Minute}, {12, 4 * time.Minute}} {
		if !s.valid() || s.budget() > time.Hour {
			t.Fatal("valid schedule rejected", s)
		}
	}
	for i, s := range []Schedule{{0, 0}, {-1, 0}, {1, time.Second}, {2, 0}, {2, -time.Minute}, {2, time.Second - 1}, {2, 59*time.Minute + 1}, {12, 5 * time.Minute}, {12, 1<<63 - 1}, {13, time.Second}} {
		var out bytes.Buffer
		dir := filepath.Join(t.TempDir(), fmt.Sprint(i))
		err := ServeScheduled(t.Context(), dir, 0, strings.NewReader(""), &out, s, nil)
		if !errors.Is(err, errProbe) || s.valid() || out.Len() != 0 {
			t.Fatal("invalid schedule started checker", s)
		}
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid schedule created a profile")
		}
	}
	var report Report
	if err := (Schedule{Observations: 1}).collect(t.Context(), 0, &report, func(_ context.Context, i int) ([32]byte, bool) { return [32]byte{byte(i + 1)}, true }); err != nil {
		t.Fatal(err)
	}
	if raw, err := json.Marshal(report); err != nil || bytes.Contains(raw, []byte("Samples")) || report.Exchanges[2] == "" {
		t.Fatal("single-round wire format changed")
	}
}

func TestCheckerWaitsAndRequiresAllObservations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var report Report
		s := Schedule{3, 10 * time.Second}
		steps := 0
		err := s.collect(t.Context(), 2, &report, func(ctx context.Context, slot int) ([32]byte, bool) {
			round := steps / 3
			if slot != (steps+2)%3 || time.Since(start) != time.Duration(round)*s.Interval {
				t.Fatal("wrong observation order or wait", steps, slot)
			}
			steps++
			switch slot {
			case 0:
				return [32]byte{byte(steps)}, true
			case 1:
				// One invalid round, then a later valid answer.
				return [32]byte{byte(steps)}, round != 1
			default:
				// The same exchange cannot count again.
				return [32]byte{42}, true
			}
		})
		if err != nil || steps != 9 || len(report.Samples) != 3 || report.Samples[1][1] != "" || report.Samples[2][1] == "" ||
			report.Exchanges[0] == "" || report.Exchanges[0] != report.Samples[2][0] || report.Exchanges[1] != "" || report.Exchanges[2] != "" {
			t.Fatal("a missing or repeated exchange counted toward a vote")
		}
	})
}

func TestCheckerCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		steps := 0
		err := (Schedule{2, time.Minute}).collect(ctx, 0, &Report{}, func(context.Context, int) ([32]byte, bool) {
			steps++
			return [32]byte{byte(steps)}, true
		})
		if !errors.Is(err, context.DeadlineExceeded) || steps != 3 {
			t.Fatal("continued after cancellation", steps, err)
		}
	})
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { var b [1]byte; _, err := (jobInput{ctx, reader}).Read(b[:]); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle job input held the checker after cancellation")
	}
}

func TestCheckerRejectsConflictingAndBackwardsVotes(t *testing.T) {
	h := make(history)
	hour := uint32(3)
	req := Request{Owner: strings.Repeat("1", 64), Agent: strings.Repeat("2", 64), Release: strings.Repeat("3", 64), Escrow: "0x" + strings.Repeat("4", 40), Hour: &hour,
		Providers: []string{"0x" + strings.Repeat("5", 40), "0x" + strings.Repeat("6", 40), "0x" + strings.Repeat("7", 40)}}
	first := "0x" + strings.Repeat("8", 64)
	second := "0x" + strings.Repeat("9", 64)
	dissent := func(slot int, observed string) string {
		if slot == 0 {
			return second
		}
		return observed
	}
	record := func(values [3]string, decide func(int, string) string) ([3][]byte, error) {
		t.Helper()
		d, err := h.begin(req)
		if err != nil {
			return [3][]byte{}, err
		}
		digests, err := d.review(req, &Report{Observed: values}, decide)
		if err == nil {
			h[req.Agent] = d
		}
		return digests, err
	}
	one, err := record([3]string{first}, dissent)
	if err != nil || len(one[0]) != 32 || one[1] != nil {
		t.Fatal("missing initial vote", err)
	}
	if _, err = record([3]string{"", second}, dissent); err != nil {
		t.Fatal("partial retry", err)
	}
	repeat, err := record([3]string{first, second}, dissent)
	if err != nil || !bytes.Equal(one[0], repeat[0]) || len(repeat[1]) != 32 {
		t.Fatal("same decision changed")
	}
	if _, err = record([3]string{first}, nil); err == nil {
		t.Fatal("signed conflicting votes")
	}
	if _, err = record([3]string{second}, dissent); err == nil {
		t.Fatal("substituted the observed result")
	}
	req.Providers[0], req.Providers[1] = req.Providers[1], req.Providers[0]
	if _, err = h.begin(req); err == nil {
		t.Fatal("changed the payout assignment")
	}
	req.Providers[0], req.Providers[1] = req.Providers[1], req.Providers[0]
	hour++
	if _, err = record([3]string{first}, nil); err != nil {
		t.Fatal("next hour denied", err)
	}
	hour--
	if _, err = h.begin(req); err == nil {
		t.Fatal("signed an earlier hour")
	}
	hour++
	req.Release = strings.Repeat("b", 64)
	if _, err = h.begin(req); err == nil {
		t.Fatal("changed release")
	}
	for i := 1; i < maxReservations; i++ {
		h[fmt.Sprint(i)] = decision{}
	}
	req.Agent = strings.Repeat("a", 64)
	if _, err = h.begin(req); err == nil {
		t.Fatal("forgot an existing vote instead of declining a new reservation")
	}
}
