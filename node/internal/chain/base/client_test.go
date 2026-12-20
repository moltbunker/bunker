package base

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func hexID(digit string, size int) string { return "0x" + strings.Repeat(digit, 2*size) }

func fixtureConfig() Config {
	return Config{
		Genesis: hexID("a", 32), Token: hexID("1", 20), TokenHash: keccak([]byte{1}),
		Escrow: hexID("2", 20), EscrowHash: keccak([]byte{2}), Payer: hexID("3", 20),
		Providers:     [3]string{hexID("4", 20), hexID("5", 20), hexID("6", 20)},
		HourlyPerSlot: "10000000000000000001",
	}
}

func reserve() Call {
	return Call{Action: "reserve", ID: hexID("b", 32), Release: hexID("c", 32), Hours: 2, Amount: "60000000000000000006"}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type node struct {
	cfg       Config
	head      block
	newest    *block
	receipt   mined
	values    map[string]string
	submitted int
	simulated map[string]any
	loseReply bool
}

func fixture(t *testing.T) (*Client, *node) {
	t.Helper()
	return fixtureWithConfig(t, fixtureConfig())
}

func fixtureWithConfig(t *testing.T, cfg Config) (*Client, *node) {
	t.Helper()
	call := reserve()
	hash := hexID("e", 32)
	bh := hexID("d", 32)
	n := &node{cfg: cfg, head: block{Hash: bh, Number: "0x2", Timestamp: "0x88"}}
	n.values = map[string]string{
		cfg.Token + input("VERSION()"):  "0x" + uintWord(32) + uintWord(5) + "312e302e30" + strings.Repeat("0", 54),
		cfg.Escrow + input("VERSION()"): "0x" + uintWord(32) + uintWord(5) + "322e302e30" + strings.Repeat("0", 54),
		"web3_clientVersion":            "anvil/v1.5.1", "eth_chainId": chainID,
		cfg.Token: "0x01", cfg.Escrow: "0x02",
		"0x313ce567":                           "0x" + uintWord(18),
		"0x95d89b41":                           "0x" + uintWord(32) + uintWord(6) + "42554e4b4552" + strings.Repeat("0", 52),
		input("token()"):                       "0x" + addressWord(cfg.Token),
		input("paused()"):                      "0x" + uintWord(0),
		input("summary(bytes32)", call.ID[2:]): "0x" + strings.Repeat("0", 64*8),
		input("hourlyPerSlot(bytes32)", call.ID[2:]):                    "0x" + amountWord(cfg.HourlyPerSlot),
		"0xdd62ed3e" + addressWord(cfg.Payer) + addressWord(cfg.Escrow): "0x" + amountWord(call.Amount),
		"0x70a08231" + addressWord(cfg.Payer):                           "0x" + amountWord(supply),
		"simulate":                                                      "0x",
	}
	for i, p := range cfg.Providers {
		n.values[input("providerOf(bytes32,uint8)", call.ID[2:], uintWord(uint64(i)))] = "0x" + addressWord(p)
	}
	payer := "0x" + addressWord(cfg.Payer)
	escrow := "0x" + addressWord(cfg.Escrow)
	amount := amountWord(call.Amount)
	mkLog := func(addr, payload, signature string, topics ...string) event {
		return event{Address: addr, TransactionIndex: "0x0", BlockNumber: n.head.Number, BlockHash: bh, TransactionHash: hash, Data: "0x" + payload,
			Topics: append([]string{keccak([]byte(signature))}, topics...)}
	}
	n.receipt = mined{Status: "0x1", TransactionHash: hash, BlockHash: bh, BlockNumber: n.head.Number, TransactionIndex: "0x0", From: cfg.Payer, To: cfg.Escrow,
		Logs: []event{
			mkLog(cfg.Token, amount, "Transfer(address,address,uint256)", payer, escrow),
			mkLog(cfg.Escrow, addressWord(cfg.Payer)+amount, "Reserved(bytes32,bytes32,address,address,uint256)", call.ID, call.Release, payer),
		},
	}
	for i := range n.receipt.Logs {
		n.receipt.Logs[i].LogIndex = quantity(uint64(i))
	}
	return n.client(t), n
}

func (n *node) client(t *testing.T) *Client {
	h := localHTTP()
	h.Transport = transport(func(req *http.Request) (*http.Response, error) {
		sender := n.cfg.Payer
		if n.cfg.Sponsor != "" {
			sender = n.cfg.Sponsor
		}
		defer req.Body.Close()
		var q struct {
			Method string
			Params []any
			ID     uint64
		}
		if req.URL.String() != endpoint || req.Method != "POST" || json.NewDecoder(req.Body).Decode(&q) != nil {
			t.Errorf("bad RPC request")
		}
		var result any
		switch q.Method {
		case "web3_clientVersion", "eth_chainId", "eth_gasPrice":
			result = n.values[q.Method]
		case "eth_accounts":
			result = []string{sender}
		case "eth_getBalance":
			if q.Params[0] != n.cfg.Sponsor {
				t.Error("checked native gas for the wrong account")
			}
			result = n.values[q.Method]
		case "eth_getCode":
			result = n.values[q.Params[0].(string)]
		case "eth_getBlockByNumber":
			result = n.head
			if n.newest != nil && (q.Params[0] == "latest" || q.Params[0] == n.newest.Number) {
				result = *n.newest
			}
			if q.Params[0] == "0x0" {
				result = block{Hash: n.cfg.Genesis, Number: "0x0"}
			}
		case "eth_getTransactionCount":
			if q.Params[0] != sender {
				t.Error("queried the wrong sender nonce")
			}
			result = quantity(uint64(n.submitted))
			if q.Params[1] == "pending" && n.values["pending"] != "" {
				result = n.values["pending"]
			}
		case "eth_call":
			tx := q.Params[0].(map[string]any)
			if tx["from"] != nil {
				n.simulated = tx
				result = n.values["simulate"]
			} else if tx["data"] == input("VERSION()") || tx["data"] == input("DOMAIN_SEPARATOR()") {
				result = n.values[tx["to"].(string)+tx["data"].(string)]
			} else {
				result = n.values[tx["data"].(string)]
			}
		case "eth_sendTransaction":
			tx := q.Params[0].(map[string]any)
			if !maps.Equal(tx, n.simulated) || tx["from"] != sender || tx["to"] != n.cfg.Escrow ||
				tx["value"] != "0x0" || tx["chainId"] != chainID || tx["nonce"] != "0x0" {
				t.Errorf("wrong or unsimulated payment")
			}
			n.submitted++
			r := n.receipt
			n.head.Transactions = []transaction{{Hash: r.TransactionHash, BlockHash: r.BlockHash, BlockNumber: r.BlockNumber, TransactionIndex: r.TransactionIndex,
				ChainID: chainID, From: sender, To: n.cfg.Escrow, Nonce: "0x0", Input: tx["data"].(string), Value: "0x0"}}
			if n.loseReply {
				return nil, io.ErrUnexpectedEOF
			}
			result = r.TransactionHash
		case "eth_getTransactionReceipt":
			result = n.receipt
		default:
			t.Errorf("unrecognized method %s", q.Method)
		}
		buf, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": q.ID, "result": result})
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(buf)))}, nil
	})
	return &Client{cfg: n.cfg, http: h, send: make(chan struct{}, 1)}
}

func TestPinsAndAmounts(t *testing.T) {
	c, n := fixture(t)
	ctx := t.Context()
	if value, err := c.Balance(ctx, n.cfg.Payer); err != nil || value != supply {
		t.Fatalf("balance %s %v", value, err)
	}
	if value, err := c.Allowance(ctx); err != nil || value != reserve().Amount {
		t.Fatalf("allowance %s %v", value, err)
	}
	for _, change := range []func(*node){
		func(n *node) { n.values["web3_clientVersion"] = "other/v1.0" },
		func(n *node) { n.values["eth_chainId"] = "0x2105" },
		func(n *node) { n.cfg.Genesis = hexID("f", 32) },
		func(n *node) { n.cfg.Payer = hexID("f", 20) },
		func(n *node) { n.values[n.cfg.Token] = "0x01ff" },
		func(n *node) { n.values[n.cfg.Escrow] = "0x" },
		func(n *node) { n.values["0x313ce567"] = "0x" + uintWord(6) },
		func(n *node) { n.values["0x95d89b41"] = "0x" + uintWord(1) },
		func(n *node) { n.values[n.cfg.Token+input("VERSION()")] = "0x" + shortText("1.0.1") },
		func(n *node) { n.values[n.cfg.Escrow+input("VERSION()")] = "0x" + shortText("2.0.1") },
		func(n *node) { n.values[input("token()")] = "0x" + addressWord(n.cfg.Payer) },
	} {
		c, n := fixture(t)
		change(n)
		if _, err := c.Send(ctx, reserve(), 0); !errors.Is(err, ErrChain) || n.submitted != 0 {
			t.Fatalf("invalid pin accepted %v", err)
		}
	}
}

func TestSendPreflight(t *testing.T) {
	ctx := t.Context()
	for _, amount := range []string{"0", "60000000000000000005", "60000000000000000007", supply} {
		c, n := fixture(t)
		n.values["0xdd62ed3e"+addressWord(n.cfg.Payer)+addressWord(n.cfg.Escrow)] = "0x" + amountWord(amount)
		if _, err := c.Send(ctx, reserve(), 0); !errors.Is(err, ErrCall) || !errors.Is(err, ErrUnsent) || n.submitted != 0 {
			t.Fatalf("allowance %s %v", amount, err)
		}
	}
	c, n := fixture(t)
	n.values["simulate"] = "0x" + uintWord(0)
	for _, call := range []Call{reserve(), {Action: "approve", Amount: "1"}} {
		if _, err := c.Send(ctx, call, 0); !errors.Is(err, ErrCall) || !errors.Is(err, ErrUnsent) || n.submitted != 0 {
			t.Fatalf("simulation %v", err)
		}
	}
	if nonce, err := c.Nonce(ctx); nonce != 0 || err != nil {
		t.Fatal(nonce, err)
	}
	if _, err := c.Send(ctx, reserve(), 1); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	n.values["pending"] = "0x1"
	if _, err := c.Nonce(ctx); !errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	if _, err := c.Send(ctx, reserve(), 0); !errors.Is(err, ErrPending) || n.submitted != 0 {
		t.Fatal(err)
	}
}

func TestRecoverNeverSubmits(t *testing.T) {
	c, n := fixture(t)
	ctx := t.Context()
	call := reserve()
	if _, err := c.Recover(ctx, call, 0); !errors.Is(err, ErrUnsent) || n.simulated != nil || n.submitted != 0 {
		t.Fatal("unused nonce", err)
	}
	n.values["pending"] = "0x1"
	if _, err := c.Recover(ctx, call, 0); !errors.Is(err, ErrPending) || n.submitted != 0 {
		t.Fatal("pending nonce", err)
	}
	delete(n.values, "pending")
	r, err := c.Send(ctx, call, 0)
	if err != nil {
		t.Fatal(err)
	}
	n.simulated = nil
	if got, err := c.Recover(ctx, call, 0); err != nil || got != r || n.submitted != 1 || n.simulated != nil {
		t.Fatal("mined nonce", got, err)
	}
	n.submitted = 0
	n.head.Transactions = nil
	if _, err := c.Recover(ctx, call, 0); !errors.Is(err, ErrUnsent) || n.simulated != nil || n.submitted != 0 {
		t.Fatal("rolled back nonce", err)
	}
}

func TestLostReplyAndConcurrentResumption(t *testing.T) {
	c, n := fixture(t)
	ctx := t.Context()
	call := reserve()
	n.loseReply = true
	if _, err := c.Send(ctx, call, 0); !errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	client := n.client(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			r, err := client.Send(ctx, call, 0)
			if err != nil || r.Hash != n.receipt.TransactionHash || r.Block != 2 || r.BlockHash != n.head.Hash {
				t.Errorf("recovery %v %v", r, err)
			}
		})
	}
	wg.Wait()
	call.Release = hexID("f", 32)
	if _, err := client.Send(ctx, call, 0); !errors.Is(err, ErrConflict) || n.submitted != 1 {
		t.Fatal(err, n.submitted)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	client.send <- struct{}{}
	if _, err := client.Send(cancelled, reserve(), 0); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	<-client.send
}

func TestVerifyCanonicalReceipt(t *testing.T) {
	for i, change := range []func(*node){
		func(n *node) { n.head.Hash = hexID("9", 32) },
		func(n *node) { n.receipt.Status = "0x0" },
		func(n *node) { n.receipt.Logs[0].Removed = true },
		func(n *node) { n.receipt.Logs[1].LogIndex = "0x0" },
		func(n *node) { n.receipt.Logs[0].Data = "0x" + uintWord(1) },
		func(n *node) { n.receipt.Logs[1].Topics[2] = hexID("9", 32) },
		func(n *node) { n.receipt.Logs[1].Address = n.cfg.Token },
		func(n *node) { n.receipt.Logs = n.receipt.Logs[1:] },
		func(n *node) { n.head.Transactions[0].Input = "0x" },
		func(n *node) { n.head.Transactions[0].Nonce = "0x1" },
		func(n *node) { n.head.Transactions[0].Value = "0x1" },
		func(n *node) { n.head.Transactions[0].ChainID = "0x2105" },
	} {
		c, n := fixture(t)
		ctx := t.Context()
		r, err := c.Send(ctx, reserve(), 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Verify(ctx, reserve(), 0, r); err != nil {
			t.Fatal(err)
		}
		change(n)
		if err := c.Verify(ctx, reserve(), 0, r); err == nil {
			t.Fatalf("verified invalid receipt %d", i)
		}
	}
}
