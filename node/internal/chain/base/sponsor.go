package base

import (
	"context"
	"math/big"
	"strings"
)

const gasLimit = 1_000_000

// Proposal reads the two independent contract nonces at a checked height.
// It never obtains a signature, creates an allowance or submits a call.
func (c *Client) Proposal(ctx context.Context, call Call, deadline uint64) (Proposal, error) {
	if c.cfg.Sponsor == "" {
		return Proposal{}, ErrConfig
	}
	p, err := c.cfg.method(call)
	if err != nil {
		return Proposal{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	head, err := c.checkedHead(ctx)
	if err != nil {
		return Proposal{}, err
	}
	q, _, err := c.sponsorship(ctx, p, head, deadline)
	return q, err
}

func (c *Client) contractNonce(ctx context.Context, tag, contract, method string) (uint64, error) {
	raw, err := c.view(ctx, tag, contract, input(method, addressWord(c.cfg.Payer)), 1)
	if err != nil {
		return 0, err
	}
	n := number(raw[0])
	if !n.IsUint64() {
		return 0, ErrCall
	}
	return n.Uint64(), nil
}

func (c *Client) sponsorship(ctx context.Context, p payment, head block, deadline uint64) (Proposal, string, error) {
	var zero Proposal
	at, err := parseQuantity(head.Timestamp)
	if err != nil || at == 0 || deadline < at {
		return zero, "", ErrCall
	}
	nonce, err := c.contractNonce(ctx, head.Number, c.cfg.Escrow, "sponsorshipNonces(address)")
	if err != nil {
		return zero, "", err
	}
	var permitNonce uint64
	if p.funding() {
		permitNonce, err = c.contractNonce(ctx, head.Number, c.cfg.Token, "nonces(address)")
		if err != nil {
			return zero, "", err
		}
		allowance, err := c.allowance(ctx, head.Number)
		if err != nil {
			return zero, "", err
		}
		if allowance != "0" {
			return zero, "", ErrCall
		}
	}
	fee, err := c.sponsorFee(ctx, head.Number)
	if err != nil {
		return zero, "", err
	}
	canonical, err := c.block(ctx, head.Number, false)
	if err != nil {
		return zero, "", err
	}
	if canonical.Hash != head.Hash {
		return zero, "", ErrChain
	}
	q, err := c.cfg.proposal(p, nonce, permitNonce, deadline)
	return q, fee, err
}

func (c *Client) checkSponsored(ctx context.Context, p payment, head block, tx map[string]string) error {
	current, fee, err := c.sponsorship(ctx, p, head, p.proposal.Deadline)
	if err != nil {
		return err
	}
	if current != p.proposal {
		return ErrSignature
	}
	tx["maxFeePerGas"] = fee
	tx["maxPriorityFeePerGas"] = "0x0"
	return nil
}

func gasQuantity(raw string) (*big.Int, error) {
	if len(raw) < 3 || len(raw) > 66 || !strings.HasPrefix(raw, "0x") {
		return nil, ErrRPC
	}
	n, ok := new(big.Int).SetString(raw[2:], 16)
	if !ok || n.Sign() < 0 || "0x"+n.Text(16) != raw {
		return nil, ErrRPC
	}
	return n, nil
}

// Pin the same maximum fee in the simulation and submission. Only the
// sponsor's native balance can cover this transaction, never the payer's.
func (c *Client) sponsorFee(ctx context.Context, tag string) (string, error) {
	raw, err := c.read(ctx, "eth_getBalance", c.cfg.Sponsor, tag)
	if err != nil {
		return "", err
	}
	balance, err := gasQuantity(raw)
	if err != nil {
		return "", err
	}
	if balance.Sign() == 0 {
		return "", ErrSponsorGas
	}
	fee, err := c.read(ctx, "eth_gasPrice")
	if err != nil {
		return "", err
	}
	price, err := gasQuantity(fee)
	if err != nil {
		return "", err
	}
	if balance.Cmp(new(big.Int).Mul(price, big.NewInt(gasLimit))) < 0 {
		return "", ErrSponsorGas
	}
	return fee, nil
}

// Peel off the sponsored envelope. The remaining events must still match
// exactly the direct call's full escrow and token transfer sequence.
func (cfg Config) sponsoredEvents(p payment, timestamp string, logs []event) ([]event, bool) {
	at, err := parseQuantity(timestamp)
	if err != nil || at == 0 || at > p.proposal.Deadline || len(logs) < 2 {
		return nil, false
	}
	payer := "0x" + addressWord(cfg.Payer)
	sponsor := "0x" + addressWord(cfg.Sponsor)
	last := logs[len(logs)-1]
	if !last.matches(cfg.Escrow, "SponsoredCall(address,address,uint256,bytes32)", p.callHash, payer, sponsor, "0x"+uintWord(p.proposal.Nonce)) {
		return nil, false
	}
	logs = logs[:len(logs)-1]
	if p.funding() {
		if !logs[0].matches(cfg.Token, "Approval(address,address,uint256)", amountWord(p.amount), payer, "0x"+addressWord(cfg.Escrow)) {
			return nil, false
		}
		logs = logs[1:]
	}
	return logs, true
}
