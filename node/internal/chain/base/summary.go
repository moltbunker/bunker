package base

import (
	"context"
	"math/big"
	"strings"
)

// Summary returns status zero only for an absent reservation. Unavailable
// or inconsistent views are errors and must never trigger a fresh payment.
func (c *Client) Summary(ctx context.Context, id string) (Summary, error) {
	if !pin(id, 32) {
		return Summary{}, ErrCall
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	head, err := c.checkedHead(ctx)
	if err != nil {
		return Summary{}, err
	}
	return c.summaryAt(ctx, id, head)
}

func (c *Client) summaryAt(ctx context.Context, id string, head block) (Summary, error) {
	s, err := c.reservationAt(ctx, id, head.Number)
	if err != nil {
		return Summary{}, err
	}
	s.ObservedAt, err = parseQuantity(head.Timestamp)
	if err != nil || s.ObservedAt == 0 || s.StartedAt > s.ObservedAt {
		return Summary{}, ErrChain
	}
	paused, err := c.view(ctx, head.Number, c.cfg.Escrow, input("paused()"), 1)
	if err != nil {
		return Summary{}, err
	}
	if paused[0] != uintWord(0) && paused[0] != uintWord(1) {
		return Summary{}, ErrChain
	}
	s.Paused = paused[0] == uintWord(1)
	b, err := c.block(ctx, head.Number, false)
	if err != nil {
		return Summary{}, err
	}
	if b.Hash != head.Hash {
		return Summary{}, ErrChain
	}
	return s, nil
}

func (c *Client) reservationAt(ctx context.Context, id, tag string) (Summary, error) {
	var zero Summary
	w, err := c.view(ctx, tag, c.cfg.Escrow, input("summary(bytes32)", id[2:]), 8)
	if err != nil {
		return zero, err
	}
	if w[7] == uintWord(0) {
		if strings.Trim(strings.Join(w, ""), "0") != "" {
			return zero, ErrChain
		}
		return Summary{Deposited: "0", Spent: "0", Refunded: "0", HourlyPerSlot: "0"}, nil
	}
	for _, field := range w[5:] {
		if !number(field).IsUint64() {
			return zero, ErrChain
		}
	}
	s := Summary{
		Release: "0x" + w[0], Deposited: number(w[2]).String(),
		Spent: number(w[3]).String(), Refunded: number(w[4]).String(),
		StartedAt: number(w[5]).Uint64(), Hours: number(w[6]).Uint64(), Status: number(w[7]).Uint64(),
	}
	s.Owner, err = address(w[1])
	if err != nil || !pin(s.Release, 32) || s.Status > 3 || s.Hours == 0 || s.Hours > maxHours {
		return zero, ErrChain
	}
	if s.Status == 1 && s.StartedAt != 0 || s.Status == 2 && s.StartedAt == 0 || s.StartedAt == 0 && s.Spent != "0" {
		return zero, ErrChain
	}
	rate, err := c.view(ctx, tag, c.cfg.Escrow, input("hourlyPerSlot(bytes32)", id[2:]), 1)
	if err != nil {
		return zero, err
	}
	unit := number(rate[0])
	s.HourlyPerSlot = unit.String()
	total := new(big.Int).Mul(unit, big.NewInt(3*int64(s.Hours)))
	if !validAmount(s.Deposited) || total.String() != s.Deposited || new(big.Int).Mod(number(w[3]), unit).Sign() != 0 {
		return zero, ErrChain
	}
	paid := new(big.Int).Add(number(w[3]), number(w[4]))
	if paid.Cmp(total) > 0 || s.Status == 3 && paid.Cmp(total) != 0 || s.Status != 3 && s.Refunded != "0" {
		return zero, ErrChain
	}
	seen := make(map[string]bool)
	for i := range s.Providers {
		raw, err := c.view(ctx, tag, c.cfg.Escrow, input("providerOf(bytes32,uint8)", id[2:], uintWord(uint64(i))), 1)
		if err != nil {
			return zero, err
		}
		provider, err := address(raw[0])
		if err != nil || provider == c.cfg.Escrow || seen[provider] {
			return zero, ErrChain
		}
		s.Providers[i] = provider
		seen[provider] = true
	}
	return s, nil
}
