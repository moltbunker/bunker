package settlement

import (
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"time"

	"bunker.local/node/internal/chain/base"
)

// The daemon supplies the state of the exact signed release while holding
// the agent's change slot. Hours is an absolute target, never a delta.
type Request struct {
	Purpose, Signature, PermitSignature string
	Action                              string
	Agent, Release                      [32]byte
	Hours                               uint32
	MaxWei                              string
	Expires                             int64
	Draft, Stopped                      bool
}

type Result struct {
	Sponsor, Decision, Digest, PermitDigest string
	Paired                                  bool
	Summary                                 base.Summary
	Balance, Allowance, Cost, TxHash        string
	Payer, Token, Escrow                    string
}

// Expired is based on the canonical block timestamp, including when a
// local development chain has advanced independently of the host clock.
func (r Result) Expired() bool {
	return r.Summary.Status == 2 && !live(r.Summary)
}

func (q Request) id() string  { return "0x" + hex.EncodeToString(q.Agent[:]) }
func (q Request) pin() string { return "0x" + hex.EncodeToString(q.Release[:]) }
func (q Request) call(action string) base.Call {
	return base.Call{Action: action, ID: q.id(), Release: q.pin()}
}
func within(amount, limit string) bool {
	a, ok := new(big.Int).SetString(amount, 10)
	b, valid := new(big.Int).SetString(limit, 10)
	return ok && valid && a.Sign() > 0 && b.Sign() > 0 && b.String() == limit && a.Cmp(b) <= 0
}
func live(s base.Summary) bool {
	return s.Status == 2 && s.ObservedAt >= s.StartedAt && (s.ObservedAt-s.StartedAt)/3600 < s.Hours
}

// Reconcile a lost acknowledgement by sender and nonce. A read may recover
// an already mined payment but can never initiate a transaction.
func (w *Wallet) recover(ctx context.Context, j *journal, q Request) error {
	p := j.Pending
	if p == nil {
		return nil
	}
	receipt, err := w.chain.Recover(ctx, p.Call, p.Nonce)
	if err == nil {
		return w.record(j, receipt)
	}
	if !errors.Is(err, base.ErrUnsent) {
		return err
	}
	// The local automining chain has neither a receipt nor a pending
	// transaction. Never submit while recovering. A matching explicit retry
	// must pass the ordinary action checks and reuse the exact saved call.
	if q.Purpose == "" && q.Action == "refund" && q.Stopped && p.Call.ID == q.id() && p.Call.Release == q.pin() && p.Call.Action != "refund" && !(p.Call.Action == "approve" && p.Call.Amount == "0") {
		j.Pending = nil
		return w.save(j)
	}
	if q.Action == "remove" && p.Call.ID == q.id() {
		return base.ErrPending
	}
	return nil
}

// Confirm both the canonical transaction and the present contract state.
// A stale or orphaned reservation is never interpreted as an unpaid draft.
func (w *Wallet) inspect(ctx context.Context, j *journal, q Request) (base.Summary, error) {
	var zero base.Summary
	last, exists := j.Orders[q.id()]
	if exists {
		if last.Call.ID != q.id() || last.Call.Release != q.pin() {
			return zero, ErrState
		}
		if err := w.chain.Verify(ctx, last.Call, last.Nonce, last.Receipt); err != nil {
			return zero, err
		}
	}
	s, err := w.chain.Summary(ctx, q.id())
	if err != nil {
		return zero, err
	}
	if !exists && s.Status == 0 {
		return s, nil
	}
	if !exists || s.Release != q.pin() || s.Owner != w.cfg.Payer || s.Hours != uint64(last.Target) || s.HourlyPerSlot != w.cfg.HourlyPerSlot {
		return zero, ErrState
	}
	if s.Providers != w.cfg.Providers && q.Action != "refund" && q.Action != "status" && q.Action != "remove" {
		return zero, ErrState
	}
	expected := map[string]uint64{"reserve": 1, "activate": 2, "extend": 2, "refund": 3}
	if s.Status == 0 || expected[last.Call.Action] != s.Status {
		return zero, ErrState
	}
	return s, nil
}

func (w *Wallet) execute(ctx context.Context, j *journal, q Request, s base.Summary) (string, error) {
	last := j.Orders[q.id()]
	switch q.Action {
	case "status", "monitor":
		return "0", nil
	case "remove":
		if s.Status != 0 && s.Status != 3 || j.Approval != nil && j.Approval.Call.ID == q.id() {
			return "", ErrState
		}
	case "start":
		if s.Status != 1 && !live(s) {
			return "", ErrState
		}
	case "serve":
		if !live(s) {
			return "", ErrState
		}
	case "activate":
		if live(s) {
			return "0", nil
		}
		if s.Status != 1 || s.Paused || q.Expires-time.Now().Unix() < int64(s.Hours)*3600 {
			return "", ErrState
		}
		return "0", w.commit(ctx, j, q, s, q.call("activate"), uint32(s.Hours))
	case "refund":
		if !q.Stopped {
			return "", ErrState
		}
		if j.Approval != nil && j.Approval.Call.ID == q.id() {
			revoke := q.call("approve")
			revoke.Amount = "0"
			if err := w.send(ctx, j, revoke, 0); err != nil {
				return "", err
			}
		}
		if s.Status == 0 || s.Status == 3 {
			return "0", nil
		}
		return "0", w.commit(ctx, j, q, s, q.call("refund"), uint32(s.Hours))
	case "quote", "fund", "extend":
		if q.Hours == 0 || q.Hours > 8784 || s.Status == 3 {
			return "", ErrState
		}
		if q.Action == "fund" && last.Call.Action == "reserve" || q.Action == "extend" && last.Call.Action == "extend" && q.Hours == last.Target {
			if last.Target != q.Hours || !within(last.Call.Amount, q.MaxWei) {
				return "", ErrState
			}
			return last.Call.Amount, nil
		}
		if s.Paused || uint64(q.Hours) <= s.Hours {
			return "", ErrState
		}
		// A payment must never promise time beyond the signed runtime limit.
		remaining := int64(q.Hours) * 3600
		if s.Status == 0 {
			if !q.Draft || q.Action == "extend" || len(j.Orders) >= 4096 {
				return "", ErrState
			}
		} else {
			if !live(s) || q.Action == "fund" {
				return "", ErrState
			}
			remaining -= int64(s.ObservedAt - s.StartedAt)
		}
		if q.Expires-time.Now().Unix() < remaining {
			return "", ErrState
		}
		rate, ok := new(big.Int).SetString(w.cfg.HourlyPerSlot, 10)
		if !ok {
			return "", ErrJournal
		}
		hours := q.Hours - uint32(s.Hours)
		cost := new(big.Int).Mul(rate, big.NewInt(int64(hours)*3)).String()
		if q.Action == "quote" {
			return cost, nil
		}
		if !within(cost, q.MaxWei) {
			return "", ErrLimit
		}
		balance, err := w.chain.Balance(ctx, w.cfg.Payer)
		if err != nil {
			return "", err
		}
		if !within(cost, balance) {
			return "", ErrLimit
		}
		if w.cfg.Sponsor != "" {
			payment := q.call("reserve")
			if q.Action == "extend" {
				payment.Action = "extend"
			}
			payment.Amount, payment.Hours = cost, hours
			return cost, w.commit(ctx, j, q, s, payment, q.Hours)
		}
		allowance, err := w.chain.Allowance(ctx)
		if err != nil {
			return "", err
		}
		approval := q.call("approve")
		approval.Amount = cost
		if a := j.Approval; a != nil {
			if a.Call != approval || a.Target != q.Hours || allowance != cost {
				return "", ErrState
			}
			if err = w.chain.Verify(ctx, a.Call, a.Nonce, a.Receipt); err != nil {
				return "", err
			}
		} else {
			if allowance != "0" {
				return "", ErrState
			}
			if err = w.send(ctx, j, approval, q.Hours); err != nil {
				return "", err
			}
		}
		payment := q.call("reserve")
		if q.Action == "extend" {
			payment.Action = "extend"
		}
		payment.Amount, payment.Hours = cost, hours
		return cost, w.send(ctx, j, payment, q.Hours)
	default:
		return "", ErrState
	}
	return "0", nil
}

// Execute serializes the payer's nonce and allowance across all agents.
// A cancelled caller cannot hold up the next request indefinitely.
func (w *Wallet) Execute(ctx context.Context, q Request) (Result, error) {
	var r Result
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	select {
	case w.slot <- struct{}{}:
		defer func() { <-w.slot }()
	case <-ctx.Done():
		return r, ctx.Err()
	}
	if q.Action == "disconnect" {
		w.session = pairing{}
	}
	if q.Action == "prepare" {
		if w.cfg.Sponsor == "" || !w.paired() {
			return r, ErrPairing
		}
		switch q.Purpose {
		case "activate", "fund", "extend", "refund":
			q.Action = q.Purpose
		default:
			return r, ErrState
		}
		w.session = pairing{pairedUntil: w.session.pairedUntil}
	} else if q.Purpose != "" {
		return r, ErrState
	}
	j, err := w.load()
	if err != nil {
		return r, err
	}
	if err = w.recover(ctx, j, q); err != nil {
		return r, err
	}
	switch q.Action {
	case "balance", "challenge", "pair", "disconnect", "authorize":
		r, err = w.sessionRequest(q)
		if err != nil {
			return Result{}, err
		}
		r, err = w.balances(ctx, r)
		if err != nil && q.Action != "balance" {
			// A refused acknowledgement must not leave new signing authority.
			w.session = pairing{}
		}
		return r, err
	}
	if head := j.Head; head != nil && (q.Action == "fund" || q.Action == "extend" || q.Action == "activate") {
		// A fork on another order must not silently free this payer's nonce.
		if err := w.chain.Verify(ctx, head.Call, head.Nonce, head.Receipt); err != nil {
			return r, err
		}
	}
	s, err := w.inspect(ctx, j, q)
	if err != nil {
		return r, err
	}
	before := j.Orders[q.id()]
	cost, err := w.execute(ctx, j, q, s)
	if err != nil {
		return r, err
	}
	if q.Purpose != "" {
		if w.session.text == "" {
			return r, ErrState
		}
		r, err = w.balances(ctx, Result{Summary: s, Cost: cost, Payer: w.cfg.Payer, Token: w.cfg.Token, Escrow: w.cfg.Escrow, Decision: w.session.text, Digest: w.session.proposal.Digest, PermitDigest: w.session.proposal.PermitDigest})
		if err != nil {
			w.session = pairing{pairedUntil: w.session.pairedUntil}
		}
		return r, err
	}
	last := j.Orders[q.id()]
	if before != last {
		if s, err = w.inspect(ctx, j, q); err != nil {
			return r, err
		}
	}
	switch q.Action {
	case "start", "serve", "activate", "remove", "monitor":
		return Result{Summary: s}, nil
	}
	r = Result{Summary: s, Cost: cost, TxHash: last.Receipt.Hash, Payer: w.cfg.Payer, Token: w.cfg.Token, Escrow: w.cfg.Escrow}
	return w.balances(ctx, r)
}

func (w *Wallet) balances(ctx context.Context, r Result) (Result, error) {
	r.Sponsor, r.Paired = w.cfg.Sponsor, w.paired()
	var err error
	r.Balance, err = w.chain.Balance(ctx, w.cfg.Payer)
	if err != nil {
		return Result{}, err
	}
	r.Allowance, err = w.chain.Allowance(ctx)
	return r, err
}
