package base

import (
	"context"
	"slices"
)

type mined struct {
	Status, TransactionHash, BlockHash, BlockNumber, TransactionIndex, From, To string
	Logs                                                                        []event
}

type event struct {
	Address, Data, TransactionHash, BlockHash, BlockNumber, TransactionIndex string
	LogIndex                                                                 string
	Topics                                                                   []string
	Removed                                                                  bool
}

func (c *Client) receipt(ctx context.Context, p payment, nonce uint64, hash string) (Receipt, error) {
	var zero Receipt
	var r mined
	if err := c.rpc(ctx, "eth_getTransactionReceipt", []any{hash}, &r); err != nil {
		return zero, err
	}
	height, err := parseQuantity(r.BlockNumber)
	if err != nil || height == 0 || r.Status != "0x1" || r.TransactionHash != hash || r.From != c.cfg.sender() || r.To != p.to {
		return zero, ErrReceipt
	}
	// Resolve the canonical block by height, not by the supplied block hash.
	b, err := c.block(ctx, r.BlockNumber, true)
	if err != nil {
		return zero, err
	}
	idx, err := parseQuantity(r.TransactionIndex)
	if err != nil || r.BlockHash != b.Hash || idx >= uint64(len(b.Transactions)) {
		return zero, ErrReceipt
	}
	tx := b.Transactions[idx]
	if tx.Hash != hash || tx.BlockHash != b.Hash || tx.BlockNumber != r.BlockNumber ||
		tx.TransactionIndex != r.TransactionIndex || tx.ChainID != chainID {
		return zero, ErrReceipt
	}
	if tx.From != c.cfg.sender() || tx.To != p.to || tx.Nonce != quantity(nonce) || tx.Value != "0x0" || tx.Input != p.input {
		return zero, ErrConflict
	}
	var previous uint64
	for i, log := range r.Logs {
		if log.Removed || log.BlockHash != b.Hash || log.BlockNumber != r.BlockNumber ||
			log.TransactionHash != hash || log.TransactionIndex != r.TransactionIndex {
			return zero, ErrReceipt
		}
		index, err := parseQuantity(log.LogIndex)
		if err != nil || i > 0 && (index <= previous || index-previous != 1) {
			return zero, ErrReceipt
		}
		previous = index
	}
	if !c.cfg.events(p, b.Timestamp, r.Logs) {
		return zero, ErrReceipt
	}
	return Receipt{Hash: hash, BlockHash: b.Hash, Block: height}, nil
}

func (e event) matches(contract, signature, payload string, indexed ...string) bool {
	return e.Address == contract && e.Data == "0x"+payload && len(e.Topics) > 0 &&
		e.Topics[0] == keccak([]byte(signature)) && slices.Equal(e.Topics[1:], indexed)
}

// Match the pinned contracts' whole event sequence. For a refund the
// unspent amount can change as checks settle, including all the way to zero.
func (cfg Config) events(p payment, timestamp string, logs []event) bool {
	if cfg.Sponsor != "" {
		var ok bool
		logs, ok = cfg.sponsoredEvents(p, timestamp, logs)
		if !ok {
			return false
		}
	}
	if len(logs) == 0 {
		return false
	}
	payer := "0x" + addressWord(cfg.Payer)
	escrow := "0x" + addressWord(cfg.Escrow)
	last := logs[len(logs)-1]
	const transfer = "Transfer(address,address,uint256)"
	switch p.action {
	case "approve":
		return len(logs) == 1 && last.matches(cfg.Token, "Approval(address,address,uint256)", amountWord(p.amount), payer, escrow)
	case "activate":
		at, err := parseQuantity(timestamp)
		return err == nil && at != 0 && len(logs) == 1 && last.matches(cfg.Escrow, "Activated(bytes32,uint256)", uintWord(at), p.id)
	case "reserve", "extend":
		amount := amountWord(p.amount)
		if len(logs) != 2 || !logs[0].matches(cfg.Token, transfer, amount, payer, escrow) {
			return false
		}
		if p.action == "reserve" {
			return last.matches(cfg.Escrow, "Reserved(bytes32,bytes32,address,address,uint256)",
				addressWord(cfg.Payer)+amount, p.id, p.release, payer)
		}
		return last.matches(cfg.Escrow, "Extended(bytes32,uint32,uint256)", uintWord(uint64(p.hours))+amount, p.id)
	case "refund":
		amount, err := words(last.Data, 1)
		if err != nil || !last.matches(cfg.Escrow, "Refunded(bytes32,address,uint256)", amount[0], p.id, payer) {
			return false
		}
		if amount[0] == uintWord(0) {
			return len(logs) == 1
		}
		return validAmount(number(amount[0]).String()) && len(logs) == 2 && logs[0].matches(cfg.Token, transfer, amount[0], escrow, payer)
	default:
		return false
	}
}
