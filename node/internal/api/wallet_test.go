package api

import (
	"testing"

	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wallet"
)

func TestWalletActionReply(t *testing.T) {
	// Other snapshot checks enforce amounts, transactions and hashes before
	// this last method-specific check. Only vary the phase and its markers.
	for _, tc := range []struct {
		action         wallet.Action
		phase          string
		fork, accepted bool
	}{
		{wallet.Request, "quoted", false, false},
		{wallet.Request, "reserved", false, true},
		{wallet.Request, "expired", false, true},
		{wallet.Cancel, "pending", false, false},
		{wallet.Cancel, "cancelled", false, true},
		{wallet.Submit, "reserved", false, false},
		{wallet.Submit, "pending", false, true},
		{wallet.Settle, "pending", false, false},
		{wallet.Settle, "disputed", true, true},
		{wallet.Reorg, "confirmed", false, false},
		{wallet.Reorg, "disputed", true, true},
		{wallet.Reconcile, "disputed", true, false},
		{wallet.Reconcile, "confirmed", false, false},
		{wallet.Reconcile, "confirmed", true, true},
	} {
		p := &pb.SimulatedPayment{State: tc.phase}
		if tc.fork {
			p.OrphanedBlockHash = "orphaned"
		}
		if tc.phase == "pending" || tc.phase == "confirmed" || tc.phase == "disputed" {
			p.Transaction = "transfer"
		}
		if walletResult(tc.action, p) != tc.accepted {
			t.Errorf("%s -> %s fork=%v", tc.action, tc.phase, tc.fork)
		}
	}
}
