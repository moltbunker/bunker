package base

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	endpoint    = "http://127.0.0.1:8545"
	chainID     = "0x7a69" // 31337
	maxResponse = 1 << 20
	timeout     = 15 * time.Second
)

func localHTTP() *http.Client {
	return &http.Client{
		Timeout:       2 * time.Second,
		Transport:     &http.Transport{Proxy: nil, DisableCompression: true, MaxResponseHeaderBytes: 8192, IdleConnTimeout: 30 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func Open(ctx context.Context, cfg Config) (*Client, error) {
	if !cfg.valid() {
		return nil, ErrConfig
	}
	c := &Client{cfg: cfg, http: localHTTP(), send: make(chan struct{}, 1)}
	if err := c.Check(ctx); err != nil {
		c.http.CloseIdleConnections()
		return nil, err
	}
	return c, nil
}

// A node can return arbitrary revert data or errors. Keep those responses
// bounded and out of daemon diagnostics.
func (c *Client) rpc(ctx context.Context, method string, params []any, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	id := c.seq.Add(1)
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return ErrRPC
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return ErrRPC
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%s: %w", method, ErrRPC)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %w", method, ErrRPC)
	}
	buf, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	var reply struct {
		JSONRPC       string
		ID            uint64
		Result, Error json.RawMessage
	}
	if err != nil || len(buf) > maxResponse || json.Unmarshal(buf, &reply) != nil ||
		reply.JSONRPC != "2.0" || reply.ID != id || reply.Error != nil || reply.Result == nil {
		return fmt.Errorf("%s: %w", method, ErrRPC)
	}
	if string(reply.Result) == "null" {
		return fmt.Errorf("%s: %w", method, ErrPending)
	}
	if json.Unmarshal(reply.Result, out) != nil {
		return fmt.Errorf("%s: %w", method, ErrRPC)
	}
	return nil
}

func (c *Client) read(ctx context.Context, method string, params ...any) (string, error) {
	var s string
	err := c.rpc(ctx, method, params, &s)
	return s, err
}

func (c *Client) view(ctx context.Context, block, to, calldata string, count int) ([]string, error) {
	result, err := c.read(ctx, "eth_call", map[string]string{"to": to, "data": calldata}, block)
	if err != nil {
		return nil, err
	}
	return words(result, count)
}

type block struct {
	Hash, Number, Timestamp string
	Transactions            []transaction
}

// Block tags anchor all contract reads in one operation to the same height.
func (c *Client) block(ctx context.Context, tag string, full bool) (block, error) {
	var header struct {
		Hash, Number, Timestamp string
		Transactions            json.RawMessage
	}
	if err := c.rpc(ctx, "eth_getBlockByNumber", []any{tag, full}, &header); err != nil {
		return block{}, err
	}
	if _, err := parseQuantity(header.Number); err != nil || tag != "latest" && header.Number != tag || !pin(header.Hash, 32) {
		return block{}, ErrChain
	}
	b := block{Hash: header.Hash, Number: header.Number, Timestamp: header.Timestamp}
	if full && json.Unmarshal(header.Transactions, &b.Transactions) != nil {
		return block{}, ErrRPC
	}
	return b, nil
}

func (c *Client) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err := c.checkedHead(ctx)
	return err
}

func (c *Client) checkedHead(ctx context.Context) (block, error) {
	var zero block
	version, err := c.read(ctx, "web3_clientVersion")
	if err != nil {
		return zero, err
	}
	if !strings.HasPrefix(strings.ToLower(version), "anvil/") {
		return zero, ErrChain
	}
	chain, err := c.read(ctx, "eth_chainId")
	if err != nil {
		return zero, err
	}
	if chain != chainID {
		return zero, ErrChain
	}
	genesis, err := c.block(ctx, "0x0", false)
	if err != nil {
		return zero, err
	}
	if genesis.Hash != c.cfg.Genesis {
		return zero, ErrChain
	}
	var accounts []string
	if err := c.rpc(ctx, "eth_accounts", nil, &accounts); err != nil {
		return zero, err
	}
	if !slices.Contains(accounts, c.cfg.sender()) {
		return zero, ErrChain
	}
	head, err := c.block(ctx, "latest", false)
	if err != nil {
		return zero, err
	}
	for _, contract := range []struct{ addr, hash string }{{c.cfg.Token, c.cfg.TokenHash}, {c.cfg.Escrow, c.cfg.EscrowHash}} {
		code, err := c.read(ctx, "eth_getCode", contract.addr, head.Number)
		if err != nil {
			return zero, err
		}
		if len(code) <= 2 || len(code) > 2+2*24576 || !data(code) {
			return zero, ErrChain
		}
		raw, _ := hex.DecodeString(code[2:])
		if keccak(raw) != contract.hash {
			return zero, ErrChain
		}
	}
	for _, check := range []struct{ addr, method, expect string }{
		{c.cfg.Token, "decimals()", uintWord(18)},
		{c.cfg.Token, "symbol()", shortText("BUNKER")},
		{c.cfg.Token, "VERSION()", shortText("1.0.0")},
		{c.cfg.Escrow, "VERSION()", shortText("2.0.0")},
		{c.cfg.Escrow, "token()", addressWord(c.cfg.Token)},
	} {
		got, err := c.read(ctx, "eth_call", map[string]string{"to": check.addr, "data": input(check.method)}, head.Number)
		if err != nil {
			return zero, err
		}
		if got != "0x"+check.expect {
			return zero, ErrChain
		}
	}
	if c.cfg.Sponsor != "" {
		for _, addr := range []string{c.cfg.Token, c.cfg.Escrow} {
			got, err := c.view(ctx, head.Number, addr, input("DOMAIN_SEPARATOR()"), 1)
			if err != nil {
				return zero, err
			}
			if got[0] != c.cfg.domain(addr) {
				return zero, ErrChain
			}
		}
	}
	return head, nil
}

func (c *Client) tokenUnits(ctx context.Context, tag, calldata string) (string, error) {
	result, err := c.view(ctx, tag, c.cfg.Token, calldata, 1)
	if err != nil {
		return "", err
	}
	return number(result[0]).String(), nil
}

func (c *Client) Balance(ctx context.Context, addr string) (string, error) {
	if !pin(addr, 20) {
		return "", ErrCall
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	head, err := c.checkedHead(ctx)
	if err != nil {
		return "", err
	}
	return c.tokenUnits(ctx, head.Number, input("balanceOf(address)", addressWord(addr)))
}

func (c *Client) allowance(ctx context.Context, tag string) (string, error) {
	return c.tokenUnits(ctx, tag, input("allowance(address,address)", addressWord(c.cfg.Payer), addressWord(c.cfg.Escrow)))
}

func (c *Client) Allowance(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	head, err := c.checkedHead(ctx)
	if err != nil {
		return "", err
	}
	return c.allowance(ctx, head.Number)
}
