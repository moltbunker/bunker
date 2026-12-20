package wallet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

type memoryLog struct {
	events  [][]byte
	loseAck bool
}

func (j *memoryLog) Append(ctx context.Context, n uint64, data []byte) error {
	if ctx.Err() != nil || int(n) != len(j.events)+1 {
		return ErrJournal
	}
	j.events = append(j.events, bytes.Clone(data))
	if j.loseAck {
		return context.DeadlineExceeded
	}
	return nil
}
func (j *memoryLog) Replay(ctx context.Context, f func([]byte) error) error {
	for _, data := range j.events {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := f(data); err != nil {
			return err
		}
	}
	return nil
}

func openWallet(t *testing.T, j *memoryLog, credit uint64) *Simulation {
	t.Helper()
	hourly := uint64(0)
	if credit > 0 {
		hourly = 300
	}
	s, err := Open(t.Context(), j, "profile", credit, hourly)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func execute(t *testing.T, s *Simulation, cmd Command) *v1.WalletSnapshot {
	t.Helper()
	r, err := s.Execute(t.Context(), "cli", cmd)
	if err != nil {
		t.Fatalf("%s: %v", cmd.Action, err)
	}
	return r
}
func paymentCommand(q *v1.SimulatedPayment, action Action) Command {
	return Command{Action: action, ID: q.OperationId, Digest: [32]byte(q.TermsSha256)}
}

func TestWalletExactClosingAndRetries(t *testing.T) {
	for _, served := range []uint32{0, 24, 720} {
		t.Run(fmt.Sprint(served), func(t *testing.T) {
			j := new(memoryLog)
			s := openWallet(t, j, 1000000)
			quote := Command{Action: Quote, ID: "op1", Order: "order1", Hours: 720}
			q := execute(t, s, quote).Payment
			if q.TotalUnits != 216000 || q.State != "quoted" {
				t.Fatal("incorrect quote")
			}
			closeOrder := paymentCommand(q, Refund)
			closeOrder.Served = served
			for i, cmd := range []Command{quote, paymentCommand(q, Request), paymentCommand(q, Submit), paymentCommand(q, Settle), closeOrder} {
				s = openWallet(t, j, 0)
				r := execute(t, s, cmd)
				again := execute(t, s, cmd)
				if again.Revision != uint64(i+2) || r.Revision != again.Revision || r.Payment.State != []string{"quoted", "reserved", "pending", "confirmed", "closed"}[i] {
					t.Fatalf("step %d replayed incorrectly", i)
				}
			}
			r := execute(t, openWallet(t, j, 0), Command{Action: Get, ID: "op1"})
			fee := uint64(served) * 3
			if r.InitialUnits != 1000000 || r.AvailableUnits != 1000000-100*fee || r.ReservedUnits+r.PendingUnits+r.EscrowUnits != 0 || r.RefundedUnits != 216000-100*fee || r.ProviderUnits != 95*fee || r.BurnedUnits != 4*fee || r.TreasuryUnits != fee || r.Payment.ServedHours != served {
				t.Fatal("closing did not conserve units")
			}
			closeOrder.Served++
			if _, err := s.Execute(t.Context(), "cli", closeOrder); !errors.Is(err, ErrConflict) {
				t.Fatalf("conflicting retry: %v", err)
			}
			if _, err := s.Execute(t.Context(), "cli", Command{Action: Quote, ID: "op2", Order: "order1", Hours: 720}); !errors.Is(err, ErrConflict) {
				t.Fatal("reused paid order")
			}
		})
	}
}

func TestWalletRefusalsAndExpiry(t *testing.T) {
	j := new(memoryLog)
	s := openWallet(t, j, 300)
	now := int64(s.lastTime)
	s.now = func() time.Time { return time.Unix(now, 0) }
	quote := Command{Action: Quote, ID: "a", Order: "unit", Hours: 1}
	q := execute(t, s, quote).Payment
	request := paymentCommand(q, Request)
	q.TermsSha256[0] ^= 1
	bad := paymentCommand(q, Request)
	for _, tc := range []struct {
		caller string
		cmd    Command
		want   error
	}{
		{"cli", Command{Action: Quote, ID: "a", Order: "unit", Hours: 2}, ErrConflict},
		{"cli", Command{Action: Quote, ID: "b", Order: "unit", Hours: 1}, ErrConflict},
		{"cli", Command{Action: Quote, ID: "b", Order: "other", Hours: MaxHours + 1}, ErrInvalid},
		{"cli", Command{Action: Quote, ID: "b", Order: "other"}, ErrInvalid},
		{"other", request, ErrConflict},
		{"cli", bad, ErrInvalid},
		{"cli", Command{Action: Submit, ID: "a", Digest: request.Digest}, ErrPhase},
		{"cli", Command{Action: Get, ID: "missing"}, ErrMissing},
	} {
		if _, err := s.Execute(t.Context(), tc.caller, tc.cmd); !errors.Is(err, tc.want) {
			t.Fatalf("expected %v, got %v", tc.want, err)
		}
	}
	if len(j.events) != 2 {
		t.Fatal("refusal changed journal")
	}
	if r := execute(t, s, request); r.AvailableUnits != 0 || r.ReservedUnits != 300 {
		t.Fatal("reservation")
	}
	now++
	q2 := execute(t, s, Command{Action: Quote, ID: "z", Order: "other", Hours: 1}).Payment
	if _, err := s.Execute(t.Context(), "cli", paymentCommand(q2, Request)); !errors.Is(err, ErrFunds) {
		t.Fatalf("overspend: %v", err)
	}
	now = int64(q.QuoteExpiresUnix) - 1
	if r := execute(t, s, Command{Action: Get, ID: "a"}); r.ReservedUnits != 300 {
		t.Fatal("early release")
	}
	now++
	if r := execute(t, s, Command{Action: Get}); r.Payment.State != "expired" || r.Payment.OperationId != "a" || r.AvailableUnits != 300 {
		t.Fatal("expired hold did not release exactly once")
	}
	if _, err := s.Execute(t.Context(), "cli", Command{Action: Submit, ID: "a", Digest: request.Digest}); !errors.Is(err, ErrPhase) {
		t.Fatal("submitted after expiry")
	}
	execute(t, s, paymentCommand(q2, Request))
	if r := execute(t, s, paymentCommand(q2, Cancel)); r.AvailableUnits != 300 || r.Payment.State != "cancelled" {
		t.Fatal("cancellation did not release")
	}
	execute(t, s, Command{Action: Quote, ID: "c", Order: "other", Hours: 1})
	now--
	if _, err := s.Execute(t.Context(), "cli", Command{Action: Get}); !errors.Is(err, ErrClock) {
		t.Fatalf("clock rollback: %v", err)
	}
	if _, err := Open(t.Context(), j, "other-profile", 0, 0); !errors.Is(err, ErrJournal) {
		t.Fatal("accepted a journal from a different profile")
	}
}

func TestWalletInterruptedSubmission(t *testing.T) {
	j := new(memoryLog)
	s := openWallet(t, j, 600)
	q := execute(t, s, Command{Action: Quote, ID: "op", Order: "order", Hours: 2}).Payment
	execute(t, s, paymentCommand(q, Request))
	submit := paymentCommand(q, Submit)
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := s.Execute(cancelled, "cli", submit); !errors.Is(err, context.Canceled) || len(j.events) != 3 {
		t.Fatalf("cancelled request: %v", err)
	}
	j.loseAck = true
	if _, err := s.Execute(t.Context(), "cli", submit); !errors.Is(err, ErrJournal) {
		t.Fatal("uncertain submission was treated as successful")
	}
	if _, err := s.Execute(t.Context(), "cli", Command{Action: Get}); !errors.Is(err, ErrJournal) {
		t.Fatal("stale view returned after interrupted write")
	}
	j.loseAck = false
	s = openWallet(t, j, 0)
	s.now = func() time.Time { return time.Unix(int64(q.QuoteExpiresUnix)+1, 0) }
	if r := execute(t, s, submit); r.Payment.State != "pending" || r.PendingUnits != 600 || r.AvailableUnits != 0 || r.Revision != 4 {
		t.Fatal("restart or expiry replayed submission")
	}
	if _, err := s.Execute(t.Context(), "cli", paymentCommand(q, Cancel)); !errors.Is(err, ErrPhase) {
		t.Fatal("pending payment released")
	}
	execute(t, s, paymentCommand(q, Settle))
	invalid := paymentCommand(q, Refund)
	invalid.Served = 3
	if _, err := s.Execute(t.Context(), "cli", invalid); !errors.Is(err, ErrPhase) {
		t.Fatal("served more hours than booked")
	}
	j.events = append(j.events, j.events[len(j.events)-1])
	if _, err := Open(t.Context(), j, "profile", 0, 0); !errors.Is(err, ErrJournal) {
		t.Fatal("duplicate journal entry accepted")
	}
}

func TestWalletConcurrentReservations(t *testing.T) {
	j := new(memoryLog)
	s := openWallet(t, j, 300)
	var wg sync.WaitGroup
	const count = 32
	commands := make([]Command, count)
	for i := range commands {
		id := fmt.Sprintf("op-%d", i)
		q := execute(t, s, Command{Action: Quote, ID: id, Order: id, Hours: 1}).Payment
		commands[i] = paymentCommand(q, Request)
	}
	for _, cmd := range commands {
		wg.Go(func() {
			if _, err := s.Execute(t.Context(), "cli", cmd); err != nil && !errors.Is(err, ErrFunds) {
				t.Errorf("reservation: %v", err)
			}
		})
	}
	wg.Wait()
	r := execute(t, openWallet(t, j, 0), Command{Action: Get})
	if r.AvailableUnits != 0 || r.ReservedUnits != 300 || r.Revision != count+2 {
		t.Fatalf("multiple reservations succeeded: %v", r)
	}
}

func TestWalletLimits(t *testing.T) {
	for _, tc := range [][2]uint64{{0, 300}, {1, 0}, {1, 100}, {1, 301}, {MaxCredit + 1, 300}, {1, MaxCredit}} {
		if ValidFunding(tc[0], tc[1]) {
			t.Fatalf("invalid fixture %v", tc)
		}
	}
	j := new(memoryLog)
	s := openWallet(t, j, MaxCredit)
	for i := range maxOrders {
		id := fmt.Sprintf("op-%d", i)
		execute(t, s, Command{Action: Quote, ID: id, Order: id, Hours: MaxHours})
	}
	if _, err := s.Execute(t.Context(), "cli", Command{Action: Quote, ID: "extra", Order: "extra", Hours: 1}); !errors.Is(err, ErrLimit) {
		t.Fatal("unbounded orders")
	}
	if _, err := Open(t.Context(), j, "profile", MaxCredit, 300); !errors.Is(err, ErrConflict) {
		t.Fatal("re-funded on reopen")
	}
}
