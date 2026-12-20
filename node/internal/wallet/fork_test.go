package wallet

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"bunker.local/node/internal/chain/fixture"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

type lostObservation struct{}

func (lostObservation) Observe(context.Context, fixture.Deposit, fixture.Checkpoint, string) (fixture.Receipt, error) {
	return fixture.Receipt{}, context.DeadlineExceeded
}

func TestWalletForkProjection(t *testing.T) {
	j := new(memoryLog)
	s := openWallet(t, j, 900)
	mine := func(id string) *v1.SimulatedPayment {
		q := execute(t, s, Command{Action: Quote, ID: id, Order: id, Hours: 1}).Payment
		execute(t, s, paymentCommand(q, Request))
		execute(t, s, paymentCommand(q, Submit))
		return execute(t, s, paymentCommand(q, Settle)).Payment
	}
	first, tip := mine("first"), mine("tip")
	if _, err := s.Execute(t.Context(), "cli", paymentCommand(first, Reorg)); !errors.Is(err, ErrPhase) {
		t.Fatal("rewound beyond the tip")
	}
	rewind := paymentCommand(tip, Reorg)
	r := execute(t, s, rewind)
	if r.Payment.State != "disputed" || r.DisputedOperationId != "tip" || r.DisputedUnits != 300 || r.EscrowUnits != 300 || r.AvailableUnits != 300 || r.HeadNumber != 1 || r.HeadHash != first.BlockHash || r.Payment.OrphanedBlockHash != tip.BlockHash {
		t.Fatalf("incorrect rewind: %v", r)
	}
	s = openWallet(t, j, 0)
	if again := execute(t, s, rewind); again.Revision != r.Revision || again.HeadHash != first.BlockHash || again.DisputedUnits != 300 {
		t.Fatal("duplicate fork changed the projection")
	}
	other := execute(t, s, Command{Action: Quote, ID: "other", Order: "other", Hours: 1}).Payment
	for _, cmd := range []Command{paymentCommand(other, Request), paymentCommand(tip, Refund), paymentCommand(tip, Cancel)} {
		if _, err := s.Execute(t.Context(), "cli", cmd); !errors.Is(err, ErrPhase) {
			t.Fatalf("allowed %s during dispute", cmd.Action)
		}
	}
	// The earlier canonical receipt may still refund, without touching
	// the disputed balance.
	if r := execute(t, s, paymentCommand(first, Refund)); r.RefundedUnits != 300 || r.AvailableUnits != 600 || r.DisputedUnits != 300 {
		t.Fatal("unaffected refund lost")
	}
	s.observers[1] = lostObservation{}
	reconcile := paymentCommand(tip, Reconcile)
	if _, err := s.Execute(t.Context(), "cli", reconcile); !errors.Is(err, fixture.ErrReceipt) {
		t.Fatalf("lost response: %v", err)
	}
	if r := execute(t, s, Command{Action: Get, ID: "tip"}); r.Payment.State != "disputed" || r.DisputedUnits != 300 {
		t.Fatal("unverified reconciliation")
	}
	s = openWallet(t, j, 0)
	r = execute(t, s, reconcile)
	if r.Payment.State != "confirmed" || r.Payment.Nonce != tip.Nonce || r.Payment.Transaction != tip.Transaction || r.Payment.BlockNumber != 2 || r.HeadNumber != 2 || r.HeadHash == tip.BlockHash || r.HeadHash != r.Payment.BlockHash || r.Payment.OrphanedBlockHash != tip.BlockHash || r.DisputedUnits != 0 || r.EscrowUnits != 300 || r.AvailableUnits != 600 {
		t.Fatalf("replacement: %v", r)
	}
	s = openWallet(t, j, 0)
	for _, action := range []Action{Submit, Settle, Reorg, Reconcile} {
		again := execute(t, s, paymentCommand(tip, action))
		if again.Revision != r.Revision || again.HeadHash != r.HeadHash || again.AvailableUnits != 600 || again.EscrowUnits != 300 {
			t.Fatalf("duplicate %s after replacement", action)
		}
	}
	execute(t, s, paymentCommand(other, Request))
}

func TestWalletReplayChecksReceipt(t *testing.T) {
	j := new(memoryLog)
	s := openWallet(t, j, 300)
	q := execute(t, s, Command{Action: Quote, ID: "op", Order: "order", Hours: 1}).Payment
	for _, action := range []Action{Request, Submit, Settle} {
		execute(t, s, paymentCommand(q, action))
	}
	var e event
	last := len(j.events) - 1
	if err := json.Unmarshal(j.events[last], &e); err != nil || e.Receipt == nil {
		t.Fatalf("missing receipt: %v", err)
	}
	e.Receipt.Deposit.Nonce++
	j.events[last], _ = json.Marshal(e)
	if _, err := Open(t.Context(), j, "profile", 0, 0); !errors.Is(err, ErrJournal) {
		t.Fatal("replayed wrong nonce")
	}
}
