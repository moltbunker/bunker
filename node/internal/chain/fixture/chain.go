// Package fixture models a disposable chain. It has no RPC endpoint, fees,
// signatures or live assets. Each block contains one simulated deposit.
package fixture

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
)

const (
	Network = "bunker-sim-v1"
	Asset   = "SIM"
	code    = "sim-escrow-v1"
)

var ErrReceipt = errors.New("simulated chain receipt could not be verified")

type Checkpoint struct {
	Number uint64
	Hash   string
}

type Deposit struct {
	Account, Operation, Transaction string
	Nonce, Units                    uint64
}

type Receipt struct {
	Network, Asset, Code string
	Deposit              Deposit
	Parent, Block        Checkpoint
	Success              bool
}

func Genesis() Checkpoint {
	return Checkpoint{Hash: fmt.Sprintf("%x", sha256.Sum256([]byte(Network)))}
}

type Observer interface {
	Observe(context.Context, Deposit, Checkpoint, string) (Receipt, error)
}

// Local derives the one valid block for this fixture branch. A replacement
// must retain the original deposit while differing from the orphaned block.
type Local struct{}

func (Local) Observe(ctx context.Context, d Deposit, parent Checkpoint, replaced string) (Receipt, error) {
	if err := ctx.Err(); err != nil {
		return Receipt{}, err
	}
	return block(d, parent, replaced), nil
}

func block(d Deposit, parent Checkpoint, replaced string) Receipt {
	number := parent.Number + 1
	input := fmt.Sprintf("%s|%s|%s|%s|%d|%s|%s|%s|%s|%d|%d", Network, Asset, code, parent.Hash, number, replaced, d.Account, d.Operation, d.Transaction, d.Nonce, d.Units)
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(input)))
	return Receipt{Network: Network, Asset: Asset, Code: code, Deposit: d, Parent: parent, Block: Checkpoint{Number: number, Hash: hash}, Success: true}
}

// Verify also runs during journal replay, without asking observers to
// re-create a historical reading or treating lost replies as failures to pay.
func Verify(d Deposit, parent Checkpoint, replaced string, r Receipt) bool {
	return d.Nonce != 0 && d.Units != 0 && r == block(d, parent, replaced)
}

// Read requires two matching views of a successful canonical deposit.
// Both views are deterministic in the local fixture. Tests can fault either.
func Read(ctx context.Context, sources [2]Observer, d Deposit, parent Checkpoint, replaced string) (Receipt, error) {
	var receipt Receipt
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return Receipt{}, err
		}
		got, err := source.Observe(ctx, d, parent, replaced)
		if err != nil || !Verify(d, parent, replaced, got) {
			return Receipt{}, ErrReceipt
		}
		receipt = got
	}
	return receipt, nil
}
