//go:build darwin || linux

package appclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

func TestReaderClockBothEstimates(t *testing.T) {
	const skew = 100 * time.Millisecond
	g, _ := signedHandover(t, skew)
	members := g.Members()
	cut := time.UnixMilli(members[0].Slot.EndsMS)
	for _, boundary := range []time.Time{cut.Add(-skew), cut.Add(skew)} {
		before := boundary.Add(-time.Millisecond)
		for _, sample := range []clockReading{{before, boundary}, {boundary, before}} {
			for i, m := range members {
				if sample.permits(g, m) != (i == 1 || i == 2) {
					t.Fatal("accepted a partial window or lost a continuous replica", i)
				}
			}
			if left := sample.deadline(members[0].Slot.EndsMS, skew).Sub(sample.wall); left > 0 {
				t.Fatal("extended the deadline beyond the earlier cutoff", left)
			}
		}
	}
}

func TestReaderClockLossBeforeDialWriteAndReply(t *testing.T) {
	g, seeds := signedHandover(t, time.Second)
	pins := &handoverPins{g: g}
	for _, when := range []string{"dial", "write", "reply"} {
		t.Run(when, func(t *testing.T) {
			guard := &readerGuard{anchor: time.Now()}
			if when == "dial" {
				guard.last = time.Now().Add(time.Hour)
			}
			calls := 0
			send := func(ctx context.Context, _ p2p.Contact, _ p2p.PaperRequest, authorize func(context.Context) error) ([]byte, error) {
				calls++
				if when == "write" {
					guard.anchor = guard.anchor.Round(0)
					if err := authorize(ctx); !errors.Is(err, routing.ErrInvalid) {
						t.Fatal("wrote with an untrusted clock", err)
					}
					return nil, p2p.ErrDenied
				}
				if err := authorize(ctx); err != nil {
					t.Fatal(err)
				}
				guard.last = time.Now().Add(time.Hour)
				return []byte("late response"), nil
			}
			for range 2 {
				var read routing.ReadObservation
				out, err := dispatch(t.Context(), pins, g, guard, seeds, "document", []byte("p002"), send, &read)
				if read.Responder != 0 {
					t.Fatal("lost clock produced a responder")
				}
				if !errors.Is(err, routing.ErrInvalid) || out != nil || !guard.lost {
					t.Fatal("continued after losing the clock", err)
				}
				// Even a subsequent good reading cannot clear the loss latch.
				guard.anchor, guard.last = time.Now(), time.Time{}
			}
			if when == "dial" && calls != 0 || when != "dial" && calls != 1 {
				t.Fatal("untrusted clock allowed a dial or retry", calls)
			}
		})
	}
}

// Use a disposable SQLite checkpoint and outbound-only host. All queries
// fail locally before dialing.
func readerTestHost(t *testing.T, cfg ReaderConfig) (*p2p.Host, *storage.Store) {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	db, err := storage.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	id, err := peer.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { id.Close() })
	if err := db.BindPeer(ctx, id.Public()); err != nil {
		t.Fatal(err)
	}
	hostCfg := p2p.Config{Network: "research", Enabled: true, OutboundOnly: true}
	for _, seed := range cfg.Seeds {
		hostCfg.Invited = append(hostCfg.Invited, seed.PublicKey)
	}
	h, err := p2p.Start(ctx, id, hostCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, db
}

// Startup must independently verify the pins and the explicit handover
// opt-in before installing any authorization.
func TestReaderClockEnrollmentAndRollback(t *testing.T) {
	ctx := t.Context()
	const skew = time.Second
	g, cfg := signedReaderSchedule(t, skew, true)
	h, db := readerTestHost(t, cfg)
	_, legacy := signedReaderSchedule(t, skew, false)
	if got, err := OpenReaderWithSkew(ctx, h, db, legacy, skew); got != nil || !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("accepted a fixed schedule as handover", err)
	}
	if err := db.CheckReader(ctx, legacy.Pin, legacy.Activation); err == nil {
		t.Fatal("wrong schedule profile installed a reader")
	}
	subset := cfg
	subset.Seeds = cfg.Seeds[1:2]
	if got, err := OpenReader(ctx, h, db, subset); got != nil || !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("implicit handover reader", err)
	}
	for _, bad := range []time.Duration{-1, 0, time.Nanosecond, time.Millisecond + 1, 24*time.Hour + 1} {
		if got, err := OpenReaderWithSkew(ctx, h, db, cfg, bad); got != nil || !errors.Is(err, routing.ErrInvalid) {
			t.Fatal("accepted invalid clock bound", bad, err)
		}
	}
	if err := db.CheckReader(ctx, cfg.Pin, cfg.Activation); err == nil {
		t.Fatal("invalid startup installed a reader")
	}
	r, err := OpenReaderWithSkew(ctx, h, db, cfg, skew)
	if err != nil || r == nil || r.guard == nil || len(r.seeds) != 4 || r.grant != g {
		t.Fatal("lost signed standby configuration", err)
	}
	if err := db.CheckReader(ctx, cfg.Pin, cfg.Activation); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 32 {
				if _, ok := r.guard.observe(g); !ok {
					t.Error("parallel samples caused spurious clock loss")
					return
				}
			}
		})
	}
	wg.Wait()
	r.guard.last = time.Now().Add(time.Hour)
	uri := fmt.Sprintf("bunker://%x/paper-index@%x", cfg.Pin.Agent, cfg.Pin.Digest)
	out, err := r.Query(ctx, uri, "document", []byte("p002"), cfg.Activation)
	if !errors.Is(err, routing.ErrInvalid) || out != nil || !r.guard.lost || len(r.slots) != 0 {
		t.Fatal("rollback survived query admission", err)
	}
	report, err := r.Availability(ctx)
	if err != nil || report.Window != routing.WindowClockLost || report.ObservedMS != 0 ||
		report.Eligible != 0 || report.Reader == nil || report.Reader.Seeds != 15 || report.Reader.Last != nil {
		t.Fatal("failed admission was recorded or clock loss hidden", report, err)
	}
	reopened, err := OpenReaderWithSkew(ctx, h, db, subset, skew)
	if err != nil || reopened == nil || reopened.guard.lost || len(reopened.seeds) != 1 {
		t.Fatal("failed explicit startup with a surviving seed", err)
	}
}

func TestFixedReaderClockRollback(t *testing.T) {
	ctx := t.Context()
	g, cfg := signedReaderSchedule(t, 0, false)
	h, db := readerTestHost(t, cfg)
	before := h.Stats()
	uri := fmt.Sprintf("bunker://%x/paper-index@%x", cfg.Pin.Agent, cfg.Pin.Digest)
	open := func(t *testing.T) *Reader {
		t.Helper()
		r, err := OpenReader(ctx, h, db, cfg)
		if err != nil || r == nil || r.guard == nil || r.grant != g || !r.guard.anchor.IsZero() {
			t.Fatal("fixed reader lost its clock or signed profile", err)
		}
		report, err := r.Availability(ctx)
		if err != nil || report.Window != routing.WindowEligible || report.Eligible != 7 ||
			report.HandoverMS != 0 || report.ClockErrorMS != 0 || report.ObservedMS != report.EstimateMS ||
			report.Reader == nil || report.Reader.Last != nil {
			t.Fatal("incorrect fresh fixed profile", report, err)
		}
		return r
	}
	read := routing.ReadObservation{Lookups: 1, Directory: 1, Queries: 1, Responder: 1}
	for _, detect := range []string{"status", "completion", "admission"} {
		t.Run(detect, func(t *testing.T) {
			r := open(t)
			if err := r.complete(ctx, read, nil); err != nil {
				t.Fatal(err)
			}
			// A wall-only timestamp exercises rollback independently of the
			// monotonic projection used for scheduled handover.
			future := time.Now().Add(5 * time.Second).Round(0)
			switch detect {
			case "status":
				r.status.Last.CompletedMS = future.UnixMilli()
			case "completion":
				r.guard.last = future
				if err := r.complete(ctx, read, nil); err != routing.ErrInvalid {
					t.Fatal("credited a response after rollback", err)
				}
			case "admission":
				r.guard.last = future
				// Even a full reader must refuse before acquiring a slot.
				for range cap(r.slots) {
					r.slots <- struct{}{}
				}
				out, err := r.Query(ctx, uri, "document", []byte("p002"), cfg.Activation)
				if out != nil || err != routing.ErrInvalid {
					t.Fatal("rollback survived query admission", err)
				}
				for range cap(r.slots) {
					<-r.slots
				}
			}
			report, err := r.Availability(ctx)
			if err != nil || !r.guard.lost || report.Window != routing.WindowClockLost ||
				report.ObservedMS != 0 || report.EstimateMS != 0 || report.Eligible != 0 ||
				report.Reader == nil || report.Reader.Last == nil {
				t.Fatal("rollback was not latched", report, err)
			}
			if detect != "completion" && report.Reader.Last.Outcome != routing.ReadAnswered {
				t.Fatal("lost prior response on status or refused admission")
			}
			// A concurrent in-flight read may complete after the fault. Replacing
			// a historical response must never clear the loss latch.
			r.guard.last = time.Now()
			if err := r.complete(ctx, read, nil); err != routing.ErrInvalid {
				t.Fatal("accepted a response after a new wall sample", err)
			}
			s := r.snapshot()
			if last := s.Reader.Last; s.Window != routing.WindowClockLost || last == nil ||
				last.Outcome != routing.ReadDenied || last.CompletedMS != 0 || last.Responder != 0 {
				t.Fatal("new response restored clock trust", s)
			}
			out, err := r.Query(ctx, uri, "document", []byte("p002"), cfg.Activation)
			if out != nil || err != routing.ErrInvalid || len(r.slots) != 0 {
				t.Fatal("reopened a latched reader", err)
			}
		})
	}
	reopened := open(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 32 {
				sample, ok := reopened.guard.observe(g)
				s := reopened.snapshot()
				if !ok || sample.wall != sample.estimate || s.Window != routing.WindowEligible || s.EstimateMS != s.ObservedMS {
					t.Error("parallel fixed samples changed clock trust or estimate")
					return
				}
			}
		})
	}
	wg.Wait()
	if h.Stats() != before {
		t.Fatal("clock diagnostics or rejected reads used the network")
	}
}
