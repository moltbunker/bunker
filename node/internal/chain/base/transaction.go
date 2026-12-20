package base

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The pinned local sender submits contract calls with zero native value.
type transaction struct {
	Hash, BlockHash, BlockNumber, TransactionIndex string
	ChainID, From, To, Nonce, Input, Value         string
}

func (c *Client) nonce(ctx context.Context, tag string) (uint64, error) {
	s, err := c.read(ctx, "eth_getTransactionCount", c.cfg.sender(), tag)
	if err != nil {
		return 0, err
	}
	return parseQuantity(s)
}

// Nonce refuses to allocate past a still-pending transaction.
func (c *Client) Nonce(ctx context.Context) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	head, err := c.checkedHead(ctx)
	if err != nil {
		return 0, err
	}
	latest, err := c.nonce(ctx, head.Number)
	if err != nil {
		return 0, err
	}
	pending, err := c.nonce(ctx, "pending")
	if err != nil {
		return 0, err
	}
	if latest != pending {
		return 0, ErrPending
	}
	return latest, nil
}

func (c *Client) simulate(ctx context.Context, p payment, head block, tx map[string]string) error {
	switch p.action {
	case "activate", "refund", "extend":
		s, err := c.summaryAt(ctx, p.id, head)
		if err != nil {
			return err
		}
		if s.Owner != c.cfg.Payer || p.release != "" && s.Release != p.release {
			return ErrCall
		}
		if p.action != "refund" && (s.HourlyPerSlot != c.cfg.HourlyPerSlot || s.Providers != c.cfg.Providers) {
			return ErrCall
		}
	}
	if c.cfg.Sponsor != "" {
		if err := c.checkSponsored(ctx, p, head, tx); err != nil {
			return err
		}
	} else if p.funding() {
		allowance, err := c.allowance(ctx, head.Number)
		if err != nil {
			return err
		}
		if allowance != p.amount {
			return fmt.Errorf("%w: exact allowance required", ErrCall)
		}
	}
	result, err := c.read(ctx, "eth_call", tx, "latest")
	if err != nil {
		return fmt.Errorf("simulate %s: %w", p.action, err)
	}
	want := "0x"
	if p.action == "approve" {
		want += uintWord(1)
	}
	if result != want {
		return fmt.Errorf("%w: %s simulation", ErrCall, p.action)
	}
	return nil
}

func (c *Client) acquire(ctx context.Context) error {
	select {
	case c.send <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Recover only reads the chain. ErrUnsent means neither the mined nor
// pending nonce has advanced. A rolled-back chain can also look unused.
func (c *Client) Recover(ctx context.Context, call Call, nonce uint64) (Receipt, error) {
	p, err := c.cfg.encode(call)
	if err != nil {
		return Receipt{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := c.acquire(ctx); err != nil {
		return Receipt{}, err
	}
	defer func() { <-c.send }()
	_, receipt, err := c.lookup(ctx, p, nonce)
	return receipt, err
}

func (c *Client) lookup(ctx context.Context, p payment, nonce uint64) (block, Receipt, error) {
	head, err := c.checkedHead(ctx)
	if err != nil {
		return block{}, Receipt{}, err
	}
	latest, err := c.nonce(ctx, head.Number)
	if err != nil {
		return block{}, Receipt{}, err
	}
	if nonce < latest {
		r, err := c.recover(ctx, p, nonce, head)
		return head, r, err
	}
	if nonce > latest {
		return block{}, Receipt{}, ErrConflict
	}
	pending, err := c.nonce(ctx, "pending")
	if err != nil {
		return block{}, Receipt{}, err
	}
	if pending != nonce {
		return block{}, Receipt{}, ErrPending
	}
	return head, Receipt{}, ErrUnsent
}

// Send requires a nonce durably assigned to this operation by the caller.
// A response lost after mining is recovered without another submission.
// ErrUnsent only accompanies a failed preflight with an observed free nonce.
func (c *Client) Send(ctx context.Context, call Call, nonce uint64) (Receipt, error) {
	var zero Receipt
	p, err := c.cfg.encode(call)
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := c.acquire(ctx); err != nil {
		return zero, err
	}
	defer func() { <-c.send }()
	head, receipt, err := c.lookup(ctx, p, nonce)
	if err != ErrUnsent {
		return receipt, err
	}

	tx := map[string]string{"from": c.cfg.sender(), "to": p.to, "data": p.input, "value": "0x0",
		"chainId": chainID, "nonce": quantity(nonce), "gas": quantity(gasLimit)}
	if err := c.simulate(ctx, p, head, tx); err != nil {
		return zero, fmt.Errorf("%w: %w", ErrUnsent, err)
	}
	hash, err := c.read(ctx, "eth_sendTransaction", tx)
	if err != nil {
		return zero, fmt.Errorf("%w: %w", ErrPending, err)
	}
	if !pin(hash, 32) {
		return zero, ErrPending
	}
	for {
		r, err := c.receipt(ctx, p, nonce, hash)
		if !errors.Is(err, ErrPending) {
			return r, err
		}
		select {
		case <-ctx.Done():
			return zero, fmt.Errorf("%w: %w", ErrPending, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Only scan a bounded window after an ambiguous send. Outside the window
// the caller needs an original receipt, never a new nonce for the same call.
func (c *Client) recover(ctx context.Context, p payment, nonce uint64, head block) (Receipt, error) {
	height, _ := parseQuantity(head.Number)
	for i := uint64(0); i < 128 && i <= height; i++ {
		b, err := c.block(ctx, quantity(height-i), true)
		if err != nil {
			return Receipt{}, err
		}
		for _, tx := range b.Transactions {
			if tx.From == c.cfg.sender() && tx.Nonce == quantity(nonce) {
				if tx.To != p.to || tx.Input != p.input || tx.Value != "0x0" || !pin(tx.Hash, 32) {
					return Receipt{}, ErrConflict
				}
				return c.receipt(ctx, p, nonce, tx.Hash)
			}
		}
	}
	return Receipt{}, ErrConflict
}

// Verify also works for transactions older than the recovery window.
func (c *Client) Verify(ctx context.Context, call Call, nonce uint64, r Receipt) error {
	if !pin(r.Hash, 32) || !pin(r.BlockHash, 32) || r.Block == 0 {
		return ErrReceipt
	}
	p, err := c.cfg.encode(call)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := c.Check(ctx); err != nil {
		return err
	}
	got, err := c.receipt(ctx, p, nonce, r.Hash)
	if err != nil {
		return err
	}
	if got != r {
		return ErrReceipt
	}
	return nil
}
