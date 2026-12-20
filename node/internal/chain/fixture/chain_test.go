package fixture

import (
	"context"
	"errors"
	"testing"
)

type fault func(*Receipt)

func (f fault) Observe(ctx context.Context, d Deposit, parent Checkpoint, replaced string) (Receipt, error) {
	r, err := (Local{}).Observe(ctx, d, parent, replaced)
	f(&r)
	return r, err
}

func TestWalletReceiptValidation(t *testing.T) {
	d := Deposit{Account: "sim-test", Operation: "op", Transaction: "sim-tx-test", Nonce: 2, Units: 300}
	parent := Genesis()
	for name, mutate := range map[string]fault{
		"network":     func(r *Receipt) { r.Network = "different-simulation" },
		"code":        func(r *Receipt) { r.Code = "sim-escrow-unknown" },
		"asset":       func(r *Receipt) { r.Asset = "other" },
		"nonce":       func(r *Receipt) { r.Deposit.Nonce++ },
		"cost":        func(r *Receipt) { r.Deposit.Units++ },
		"payer":       func(r *Receipt) { r.Deposit.Account = "sim-other" },
		"operation":   func(r *Receipt) { r.Deposit.Operation = "other" },
		"transaction": func(r *Receipt) { r.Deposit.Transaction = "sim-tx-other" },
		"parent":      func(r *Receipt) { r.Parent.Number++ },
		"fork":        func(r *Receipt) { r.Block.Hash = parent.Hash },
		"reverted":    func(r *Receipt) { r.Success = false },
	} {
		t.Run(name, func(t *testing.T) {
			// A second view cannot override disagreement. Even two matching
			// responses must describe the exact expected canonical event.
			for _, views := range [][2]Observer{{Local{}, mutate}, {mutate, mutate}} {
				if _, err := Read(t.Context(), views, d, parent, ""); !errors.Is(err, ErrReceipt) {
					t.Fatalf("invalid receipt accepted: %v", err)
				}
			}
		})
	}
	views := [2]Observer{Local{}, Local{}}
	a, err := Read(t.Context(), views, d, parent, "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Read(t.Context(), views, d, parent, a.Block.Hash)
	if err != nil || b.Block.Number != 1 || a.Block.Hash == b.Block.Hash || a.Deposit != b.Deposit || Verify(d, parent, a.Block.Hash, a) {
		t.Fatalf("branch replacement: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Read(ctx, views, d, parent, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled observation: %v", err)
	}
}
