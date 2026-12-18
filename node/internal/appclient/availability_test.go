//go:build darwin || linux

package appclient

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime/paper"
)

func TestReaderAvailabilityCheckpoint(t *testing.T) {
	for _, scheduled := range []bool{false, true} {
		t.Run(fmt.Sprintf("standby=%t", scheduled), func(t *testing.T) {
			ctx := t.Context()
			g, cfg := signedReaderSchedule(t, 0, scheduled)
			last := len(cfg.Seeds) - 1
			cfg.Seeds = []p2p.Contact{cfg.Seeds[last], cfg.Seeds[1]}
			h, db := readerTestHost(t, cfg)
			start := func() *Reader {
				t.Helper()
				var r *Reader
				var err error
				if scheduled {
					r, err = OpenReaderWithSkew(ctx, h, db, cfg, time.Second)
				} else {
					r, err = OpenReader(ctx, h, db, cfg)
				}
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			r := start()
			before := h.Stats()
			uri := fmt.Sprintf("bunker://%x/paper-index@%x", cfg.Pin.Agent, cfg.Pin.Digest)
			read := func(ctx context.Context, activation [32]byte, want error) {
				t.Helper()
				got, err := r.Query(ctx, uri, "document", []byte("p002"), activation)
				if got != nil || !errors.Is(err, want) {
					t.Fatal("unexpected admission", got, err)
				}
			}
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			read(canceled, cfg.Activation, context.Canceled)
			read(ctx, [32]byte{}, routing.ErrInvalid)
			if cap(r.slots) != 4 {
				t.Fatal("read admission limit changed")
			}
			for range cap(r.slots) {
				r.slots <- struct{}{}
			}
			read(ctx, cfg.Activation, paper.ErrBusy)
			report, err := r.Availability(ctx)
			if err != nil || report.Reader == nil || report.Reader.Last != nil ||
				report.Reader.Seeds != 2|1<<last || report.Window != routing.WindowEligible ||
				report.Activation != g.Digest() || report.Release != g.Release().Digest || report.Standby != nil {
				t.Fatal("status after rejected reads", report, err)
			}
			for range cap(r.slots) {
				<-r.slots
			}
			if got, err := r.Availability(canceled); !errors.Is(err, context.Canceled) || got != (routing.Availability{}) {
				t.Fatal("canceled status disclosed a snapshot", err)
			}
			if err := r.complete(ctx, routing.ReadObservation{Lookups: 2}, ErrUnavailable); err != ErrUnavailable {
				t.Fatal(err)
			}
			report, err = r.Availability(ctx)
			if err != nil || report.Reader.Last == nil || report.Reader.Last.Outcome != routing.ReadUnavailable ||
				report.Reader.Last.Lookups != 2 || report.Reader.Last.Queries != 0 || report.Reader.Last.Directory != 0 {
				t.Fatal("failed lookup became application evidence", report, err)
			}
			report.Reader.Last.Outcome = routing.ReadAnswered
			report.Reader.Seeds = 0
			again, err := r.Availability(ctx)
			if err != nil || again.Reader.Seeds == 0 || again.Reader.Last.Outcome != routing.ReadUnavailable {
				t.Fatal("status aliases mutable reader state", err)
			}
			r = start()
			reopened, err := r.Availability(ctx)
			if err != nil || reopened.Reader.Last != nil {
				t.Fatal("restart retained an observation", err)
			}
			if err := db.RevokeReader(ctx, cfg.Pin, cfg.Activation); err != nil {
				t.Fatal(err)
			}
			read(ctx, cfg.Activation, release.ErrInvalid)
			if got := r.snapshot().Reader.Last; got == nil || got.Outcome != routing.ReadDenied ||
				got.Queries != 0 || got.Lookups != 0 || len(r.slots) != 0 {
				t.Fatal("revocation counted as an exchange", got)
			}
			if got, err := r.Availability(ctx); !errors.Is(err, release.ErrInvalid) || got != (routing.Availability{}) {
				t.Fatal("returned status under revoked authority", got, err)
			}
			if h.Stats() != before {
				t.Fatal("local status or a refused query used the network")
			}
		})
	}
}

// A configured D is still a future seed. A read may be admitted before
// handover without ever being authorized to dial a peer.
func TestReaderOnlyFutureSeed(t *testing.T) {
	g, cfg := signedReaderSchedule(t, time.Second, true)
	cfg.Seeds = cfg.Seeds[3:]
	h, db := readerTestHost(t, cfg)
	ctx, cancel := context.WithDeadline(t.Context(), time.UnixMilli(g.Members()[3].Slot.StartsMS))
	defer cancel()
	r, err := OpenReaderWithSkew(ctx, h, db, cfg, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	uri := fmt.Sprintf("bunker://%x/paper-index@%x", cfg.Pin.Agent, cfg.Pin.Digest)
	before := h.Stats()
	if reply, err := r.Query(ctx, uri, "document", []byte("p002"), cfg.Activation); err != ErrUnavailable || reply != nil {
		t.Fatal("queried a future seed", err)
	}
	s, err := r.Availability(ctx)
	if err != nil || s.Reader == nil || s.Reader.Seeds != 8 || s.Eligible&s.Reader.Seeds != 0 ||
		s.Reader.Last == nil || s.Reader.Last.CompletedMS <= 0 || s.Reader.Last.Outcome != routing.ReadUnavailable ||
		s.Reader.Last.Lookups|s.Reader.Last.Queries|s.Reader.Last.Directory|s.Reader.Last.Responder != 0 ||
		h.Stats() != before || len(r.slots) != 0 {
		t.Fatal("ineligible member counted as attempted", s, err)
	}
}

func TestReadCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, cfg := signedReaderSchedule(t, 0, false)
		r := &Reader{grant: g, status: routing.ReaderStatus{Seeds: 7}}
		pins := &handoverPins{g: g}
		for _, test := range []struct {
			outcome routing.ReadOutcome
			want    error
		}{
			{routing.ReadAnswered, nil},
			{routing.ReadMissing, paper.ErrMissing},
			{routing.ReadDeadline, context.DeadlineExceeded},
			{routing.ReadCanceled, context.Canceled},
			{routing.ReadDenied, routing.ErrInvalid},
			{routing.ReadUnavailable, ErrUnavailable},
		} {
			read := routing.ReadObservation{Lookups: 6, Directory: 3}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			send := func(ctx context.Context, _ p2p.Contact, _ p2p.PaperRequest, authorize func(context.Context) error) ([]byte, error) {
				if err := authorize(ctx); err != nil {
					t.Fatal(err)
				}
				switch test.outcome {
				case routing.ReadMissing:
					return nil, paper.ErrMissing
				case routing.ReadDenied:
					return nil, nil
				case routing.ReadUnavailable:
					return nil, p2p.ErrDenied
				}
				return []byte("checked"), nil
			}
			hints := []p2p.Contact{cfg.Seeds[2], cfg.Seeds[1]}
			_, err := dispatch(ctx, pins, g, nil, hints, "document", []byte("p002"), send, &read)
			// Cancellation and deadline may race a successful transport.
			if test.outcome == routing.ReadCanceled {
				cancel()
			}
			if test.outcome == routing.ReadDeadline {
				time.Sleep(time.Second)
			}
			err = r.complete(ctx, read, err)
			cancel()
			want := routing.ReadObservation{CompletedMS: time.Now().UnixMilli(), Lookups: 6, Directory: 3, Queries: 4, Outcome: test.outcome}
			if test.outcome == routing.ReadAnswered || test.outcome == routing.ReadMissing {
				want.Responder = 3
			} else if test.outcome == routing.ReadUnavailable {
				want.Queries = 6
			}
			if got := r.snapshot().Reader.Last; err != test.want || got == nil || *got != want {
				t.Fatal("incorrect completion", got, err, want)
			}
		}
		time.Sleep(time.Until(time.UnixMilli(g.ExpiresMS())))
		if got := r.snapshot(); got.Window != routing.WindowExpired || got.Eligible != 0 || got.Reader.Last == nil {
			t.Fatal("expired grant lost local diagnostics", got)
		}
	})
}

func TestConcurrentReadObservations(t *testing.T) {
	g, _ := signedHandover(t, time.Second)
	r := &Reader{grant: g, guard: &readerGuard{anchor: time.Now()}, status: routing.ReaderStatus{Seeds: 6}}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			var previous int64
			for i := range 64 {
				ordinal := uint32(2 + i%2)
				mask := uint32(1 << (ordinal - 1))
				read := routing.ReadObservation{Lookups: mask, Queries: mask, Directory: ordinal, Responder: ordinal}
				if err := r.complete(t.Context(), read, nil); err != nil {
					t.Error(err)
					return
				}
				s := r.snapshot()
				last := s.Reader.Last
				if last == nil || last.CompletedMS < previous || last.CompletedMS > s.ObservedMS ||
					last.Directory != last.Responder || last.Lookups != last.Queries ||
					last.Lookups != 1<<(last.Responder-1) || last.Outcome != routing.ReadAnswered {
					t.Error("torn or reordered observation", last, previous)
					return
				}
				previous = last.CompletedMS
				last.Queries = 0
			}
		})
	}
	wg.Wait()
	r.guard.last = time.Now().Add(time.Hour)
	if got := r.snapshot(); got.Window != routing.WindowClockLost || got.ObservedMS != 0 || got.Eligible != 0 ||
		got.Reader.Last == nil || got.Reader.Last.Outcome != routing.ReadAnswered {
		t.Fatal("lost clock obscured historical evidence", got)
	}
}

func TestReadAttemptDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, cfg := signedReaderSchedule(t, 0, false)
		pins := &handoverPins{g: g}
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		send := func(ctx context.Context, _ p2p.Contact, req p2p.PaperRequest, authorize func(context.Context) error) ([]byte, error) {
			if err := authorize(ctx); err != nil {
				t.Fatal(err)
			}
			if req.Endpoint == g.Members()[0].Endpoint {
				time.Sleep(2 * time.Second)
				return nil, paper.ErrMissing
			}
			return []byte("on time"), nil
		}
		var read routing.ReadObservation
		reply, err := dispatch(ctx, pins, g, nil, cfg.Seeds[:2], "document", []byte("p002"), send, &read)
		if err != nil || string(reply) != "on time" || read.Queries != 3 || read.Responder != 2 {
			t.Fatal("attributed a late reply to the first peer", read, err)
		}
	})
}

// The virtual clock supplies equal wall and estimated readings. Check the
// last nanosecond before each boundary as well as the exact millisecond
// serialized in the local diagnostic.
func TestReadCompletionAtHandover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const skew = 40 * time.Millisecond
		g, _ := signedHandover(t, skew)
		r := &Reader{grant: g, status: routing.ReaderStatus{Seeds: 15}}
		h := time.UnixMilli(g.Members()[3].Slot.StartsMS)
		end := time.UnixMilli(g.ExpiresMS()).Add(-skew)
		for _, test := range []struct {
			at      time.Time
			allowed uint32
		}{
			{h.Add(-skew - time.Nanosecond), 7},
			{h.Add(-skew), 6},
			{h.Add(skew - time.Nanosecond), 6},
			{h.Add(skew), 14},
			{end.Add(-time.Nanosecond), 14},
			{end, 0},
		} {
			time.Sleep(time.Until(test.at))
			for i, m := range g.Members() {
				bit := uint32(1 << i)
				read := routing.ReadObservation{Lookups: 2, Directory: 2, Queries: bit, Responder: uint32(i + 1)}
				for _, response := range []error{nil, paper.ErrMissing} {
					err := r.complete(t.Context(), read, response)
					last := r.snapshot().Reader.Last
					if last == nil || last.CompletedMS != test.at.UnixMilli() {
						t.Fatal("wrong completion time", last, test.at)
					}
					if test.allowed&bit == 0 {
						if err != routing.ErrInvalid || last.Responder != 0 || last.Outcome != routing.ReadDenied {
							t.Fatal("credited an out-of-window reply", i, last, err)
						}
						continue
					}
					want := routing.ReadAnswered
					if response == paper.ErrMissing {
						want = routing.ReadMissing
					}
					if err != response || last.Responder != read.Responder || last.Outcome != want ||
						g.Check(m, time.UnixMilli(last.CompletedMS)) != nil {
						t.Fatal("reply and recorded timestamp disagree", i, last, err)
					}
				}
			}
		}
	})
}

func TestReadClockResetBeforeCompletion(t *testing.T) {
	g, _ := signedHandover(t, time.Second)
	r := &Reader{grant: g, guard: &readerGuard{anchor: time.Now()}, status: routing.ReaderStatus{Seeds: 2}}
	if err := r.guard.check(g, g.Members()[1]); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	r.status.Last = &routing.ReadObservation{
		CompletedMS: future.UnixMilli(), Lookups: 2, Queries: 2, Directory: 2, Responder: 2, Outcome: routing.ReadAnswered,
	}
	r.guard.last = future
	for _, response := range []error{nil, paper.ErrMissing} {
		read := routing.ReadObservation{Lookups: 2, Directory: 2, Queries: 2, Responder: 2}
		err := r.complete(t.Context(), read, response)
		s := r.snapshot()
		if err != routing.ErrInvalid || s.Window != routing.WindowClockLost || s.Reader.Last == nil ||
			s.Reader.Last.Outcome != routing.ReadDenied || s.Reader.Last.Responder != 0 || s.Reader.Last.CompletedMS != 0 {
			t.Fatal("trusted a reply after losing the clock", s, err)
		}
	}
}
