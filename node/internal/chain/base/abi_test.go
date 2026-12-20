package base

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestStrictABI(t *testing.T) {
	cfg := fixtureConfig()
	if !cfg.valid() {
		t.Fatal("invalid fixture")
	}
	for _, invalid := range []string{"", "0", "01", "-1", "+1", "1.0", "1e18", " 1", supply + "0", "100000000000000000000000000001"} {
		cfg.HourlyPerSlot = invalid
		if _, err := Open(t.Context(), cfg); !errors.Is(err, ErrConfig) {
			t.Fatalf("rate %q %v", invalid, err)
		}
	}
	cfg = fixtureConfig()
	cfg.Providers[1] = cfg.Providers[0]
	if cfg.valid() {
		t.Fatal("repeated provider")
	}
	cfg = fixtureConfig()
	for _, call := range []Call{
		{Action: "transfer", Amount: "1"},
		{Action: "approve", Amount: "02"},
		{Action: "reserve", Hours: 2, ID: reserve().ID, Release: reserve().Release, Amount: "60000000000000000005"},
		{Action: "extend", Hours: maxHours + 1, ID: reserve().ID},
		{Action: "activate", ID: hexID("0", 32)},
		{Action: "refund", ID: hexID("F", 32)},
	} {
		if _, err := cfg.encode(call); !errors.Is(err, ErrCall) {
			t.Errorf("accepted %+v", call)
		}
	}
	p, err := cfg.encode(Call{Action: "approve", Amount: "0"})
	if err != nil || p.input != "0x095ea7b3"+addressWord(cfg.Escrow)+uintWord(0) || p.to != cfg.Token {
		t.Fatal("bad revoke", err)
	}
	p, err = cfg.encode(reserve())
	if err != nil || len(p.input) != 10+64*8 || p.to != cfg.Escrow {
		t.Fatal("bad reserve", err)
	}
}

func TestSummaryTimePauseAndAccounting(t *testing.T) {
	c, n := fixture(t)
	ctx := t.Context()
	call := reserve()
	n.values[input("paused()")] = "0x" + uintWord(1)
	s, err := c.Summary(ctx, call.ID)
	if err != nil || s.Status != 0 || !s.Paused || s.ObservedAt != 136 || s.Deposited != "0" {
		t.Fatal(s, err)
	}
	key := input("summary(bytes32)", call.ID[2:])
	prefix := "0x" + call.Release[2:] + addressWord(c.cfg.Payer) + amountWord(call.Amount) + amountWord(c.cfg.HourlyPerSlot)
	suffix := uintWord(120) + uintWord(2)
	n.values[key] = prefix + uintWord(0) + suffix + uintWord(2)
	s, err = c.Summary(ctx, call.ID)
	if err != nil || s.Status != 2 || s.Spent != n.cfg.HourlyPerSlot || s.Providers != n.cfg.Providers || s.StartedAt != 120 || s.Hours != 2 || s.Owner != n.cfg.Payer || s.Release != call.Release {
		t.Fatal(s, err)
	}
	const amount = "50000000000000000005"
	n.values[key] = prefix + amountWord(amount) + suffix + uintWord(3)
	s, err = c.Summary(ctx, call.ID)
	if err != nil || s.Refunded != amount || s.Status != 3 {
		t.Fatal(s, err)
	}
	for _, invalid := range []string{
		prefix + uintWord(1) + suffix + uintWord(3),
		prefix + uintWord(1) + suffix + uintWord(2),
		prefix + uintWord(0) + suffix + uintWord(0),
		prefix + uintWord(0) + uintWord(137) + uintWord(2) + uintWord(2),
		prefix + uintWord(0) + uintWord(120) + uintWord(3) + uintWord(2),
		prefix + uintWord(0) + suffix + amountWord(supply),
	} {
		n.values[key] = invalid
		if _, err := c.Summary(ctx, call.ID); !errors.Is(err, ErrChain) {
			t.Fatal(err)
		}
	}
}

func TestSettlementEvents(t *testing.T) {
	cfg := fixtureConfig()
	id := reserve().ID
	payer := "0x" + addressWord(cfg.Payer)
	escrow := "0x" + addressWord(cfg.Escrow)
	mk := func(contract, payload, sig string, topics ...string) event {
		return event{Address: contract, Data: "0x" + payload, Topics: append([]string{keccak([]byte(sig))}, topics...)}
	}
	const transfer = "Transfer(address,address,uint256)"
	rate := amountWord(cfg.HourlyPerSlot)
	amount := amountWord(reserve().Amount)
	for _, tc := range []struct {
		call Call
		logs []event
	}{
		{Call{Action: "approve", Amount: "0"}, []event{mk(cfg.Token, uintWord(0), "Approval(address,address,uint256)", payer, escrow)}},
		{Call{Action: "activate", ID: id}, []event{mk(cfg.Escrow, uintWord(255), "Activated(bytes32,uint256)", id)}},
		{Call{Action: "refund", ID: id}, []event{mk(cfg.Escrow, uintWord(0), "Refunded(bytes32,address,uint256)", id, payer)}},
		{Call{Action: "refund", ID: id}, []event{mk(cfg.Token, rate, transfer, escrow, payer), mk(cfg.Escrow, rate, "Refunded(bytes32,address,uint256)", id, payer)}},
		{Call{Action: "extend", ID: id, Hours: 2}, []event{mk(cfg.Token, amount, transfer, payer, escrow), mk(cfg.Escrow, uintWord(2)+amount, "Extended(bytes32,uint32,uint256)", id)}},
	} {
		p, err := cfg.encode(tc.call)
		if err != nil || !cfg.events(p, "0xff", tc.logs) {
			t.Fatalf("incorrect %s %v", tc.call.Action, err)
		}
		tc.logs[0].Data = "0x" + uintWord(1)
		if cfg.events(p, "0xff", tc.logs) {
			t.Fatalf("mismatched %s accepted", tc.call.Action)
		}
	}
}

func TestLocalTransport(t *testing.T) {
	h := localHTTP()
	if h.Transport.(*http.Transport).Proxy != nil || h.Timeout <= 0 || h.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("unsafe local HTTP transport")
	}
	c, _ := fixture(t)
	for _, body := range []string{
		strings.Repeat("x", maxResponse+1),
		`{"jsonrpc":"2.0","id":11,"result":"anvil/v1.5.1"}`,
		`{"jsonrpc":"2.0","id":3,"error":{"message":"private details"}}`,
	} {
		c.http.Transport = transport(func(req *http.Request) (*http.Response, error) {
			req.Body.Close()
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		err := c.Check(t.Context())
		if !errors.Is(err, ErrRPC) || strings.Contains(err.Error(), "private details") {
			t.Fatal(err)
		}
	}
}
