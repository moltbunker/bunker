package settlement

import (
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/chain/base"
)

func TestUnminedIntentRequiresFreshAuthorization(t *testing.T) {
	for _, tc := range []struct {
		action, stop string
		setup        []string
	}{
		{"fund", "approve", nil},
		{"fund", "reserve", nil},
		{"activate", "activate", []string{"fund"}},
		{"extend", "approve", []string{"fund", "activate"}},
		{"extend", "extend", []string{"fund", "activate"}},
	} {
		t.Run(tc.action+"-"+tc.stop, func(t *testing.T) {
			w, c := paymentFixture(t)
			for _, action := range tc.setup {
				execute(t, w, action)
			}
			q := request(tc.action)
			c.interrupt = tc.stop
			if _, err := w.Execute(t.Context(), q); !errors.Is(err, base.ErrPending) {
				t.Fatal(err)
			}
			intent := readJournal(t, w).Pending
			if intent == nil || intent.Call.Action != tc.stop {
				t.Fatal("missing intent")
			}
			w = c.reopen()
			sends := c.sends
			execute(t, w, "status")
			if _, err := w.Execute(t.Context(), Request{Action: "balance"}); err != nil {
				t.Fatal(err)
			}
			short := q
			short.Expires = time.Now().Add(time.Minute).Unix()
			if _, err := w.Execute(t.Context(), short); !errors.Is(err, ErrState) {
				t.Fatalf("short lifetime accepted %v", err)
			}
			if tc.action != "activate" {
				changed := q
				changed.Hours++
				changed.MaxWei = units(8)
				if _, err := w.Execute(t.Context(), changed); err == nil {
					t.Fatal("changed target accepted")
				}
				reduced := q
				reduced.MaxWei = "1"
				if _, err := w.Execute(t.Context(), reduced); !errors.Is(err, ErrLimit) {
					t.Fatal(err)
				}
			}
			if p := readJournal(t, w).Pending; p == nil || *p != *intent || c.sends != sends {
				t.Fatal("nonce changed before authorized retry")
			}
			execute(t, w, tc.action)
			if p := readJournal(t, w).Pending; p != nil || len(c.mined) <= int(intent.Nonce) || c.mined[intent.Nonce].Call != intent.Call {
				t.Fatal("retry did not settle the claimed call at the original nonce")
			}
		})
	}
}

func TestInterruptedExtensionCanBeCancelledForRefund(t *testing.T) {
	w, c := paymentFixture(t)
	execute(t, w, "fund")
	execute(t, w, "activate")
	c.interrupt = "extend"
	if _, err := w.Execute(t.Context(), request("extend")); !errors.Is(err, base.ErrPending) {
		t.Fatal(err)
	}
	w = c.reopen()
	q := request("refund")
	q.Stopped = false
	if _, err := w.Execute(t.Context(), q); !errors.Is(err, ErrState) || readJournal(t, w).Pending == nil {
		t.Fatal("cancelled a running deployment", err)
	}
	before := len(c.mined)
	r := execute(t, w, "refund")
	if r.Summary.Status != 3 || r.Summary.Hours != 2 || r.Summary.Refunded != units(2) || r.Allowance != "0" || len(c.mined) != before+2 {
		t.Fatalf("unexpected refund %+v", r)
	}
	if c.mined[before].Call.Action != "approve" || c.mined[before].Call.Amount != "0" || c.mined[before+1].Call.Action != "refund" {
		t.Fatal("unconfirmed extension submitted during refund")
	}
}

func TestRejectStaleSettlement(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*base.Summary, *Request)
	}{
		{"owner", func(s *base.Summary, _ *Request) { s.Owner = s.Providers[0] }},
		{"on-chain release", func(s *base.Summary, q *Request) { s.Release = q.id() }},
		{"local release", func(_ *base.Summary, q *Request) { q.Release[0]++ }},
		{"provider replaced", func(s *base.Summary, _ *Request) { s.Providers[0] = s.Owner }},
		{"price", func(s *base.Summary, _ *Request) { s.HourlyPerSlot = "1" }},
		{"term", func(s *base.Summary, _ *Request) { s.Hours++ }},
		{"missing", func(s *base.Summary, _ *Request) { *s = base.Summary{} }},
		{"expired", func(s *base.Summary, _ *Request) { s.ObservedAt = s.StartedAt + 3600*s.Hours }},
		{"paused", func(s *base.Summary, _ *Request) { s.Paused = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, c := paymentFixture(t)
			execute(t, w, "fund")
			execute(t, w, "activate")
			q := request("extend")
			s := c.orders[q.id()]
			tc.change(&s, &q)
			c.orders[q.id()] = s
			sends := c.sends
			if _, err := c.reopen().Execute(t.Context(), q); !errors.Is(err, ErrState) || c.sends != sends {
				t.Fatal("accepted stale extension", err)
			}
		})
	}
}

func TestPrepaidEndFollowsTheExtendedChainClock(t *testing.T) {
	w, c := paymentFixture(t)
	execute(t, w, "fund")
	if execute(t, w, "monitor").Expired() {
		t.Fatal("unactivated term expired")
	}
	execute(t, w, "activate")
	execute(t, w, "extend")
	id := request("serve").id()
	s := c.orders[id]
	s.ObservedAt = s.StartedAt + 5*3600 - 1
	c.orders[id] = s
	w = c.reopen()
	sends := c.sends
	if execute(t, w, "monitor").Expired() {
		t.Fatal("extension ignored")
	}
	execute(t, w, "serve")
	s.ObservedAt++
	c.orders[id] = s
	if !execute(t, w, "monitor").Expired() {
		t.Fatal("deadline missed")
	}
	for _, action := range []string{"serve", "start", "activate"} {
		if _, err := w.Execute(t.Context(), request(action)); !errors.Is(err, ErrState) {
			t.Fatalf("expired %s accepted: %v", action, err)
		}
	}
	if c.sends != sends {
		t.Fatal("checking expiry caused a payment")
	}
	if execute(t, w, "refund").Summary.Refunded != units(5) {
		t.Fatal("missed hours were billed")
	}
}

func TestOrphanedReceiptFreezesNewSpending(t *testing.T) {
	w, c := paymentFixture(t)
	execute(t, w, "fund")
	execute(t, w, "activate")
	sends := c.sends
	c.mined[len(c.mined)-1].Receipt.BlockHash = c.cfg.Genesis
	other := request("fund")
	other.Agent[0]++
	other.Release[0]++
	for _, q := range []Request{request("status"), request("extend"), other} {
		if _, err := c.reopen().Execute(t.Context(), q); !errors.Is(err, base.ErrReceipt) || c.sends != sends {
			t.Fatalf("orphaned block allowed %s %v", q.Action, err)
		}
	}
}

func TestOrphanedApprovalCannotAuthorizeRetry(t *testing.T) {
	w, c := paymentFixture(t)
	c.interrupt = "reserve"
	q := request("fund")
	if _, err := w.Execute(t.Context(), q); !errors.Is(err, base.ErrPending) {
		t.Fatal(err)
	}
	sends := c.sends
	c.mined[0].Receipt.BlockHash = c.cfg.Genesis
	if _, err := c.reopen().Execute(t.Context(), q); !errors.Is(err, base.ErrReceipt) || c.sends != sends {
		t.Fatal("retried with an orphaned approval", err)
	}
}

func TestReadOnlyPaymentViewsAndLimits(t *testing.T) {
	w, c := paymentFixture(t)
	if r, err := w.Execute(t.Context(), Request{Action: "balance"}); err != nil || r.Payer != c.cfg.Payer || r.Token != c.cfg.Token || r.Escrow != c.cfg.Escrow || r.Allowance != "0" {
		t.Fatal(r, err)
	}
	if r := execute(t, w, "quote"); r.Cost != units(2) || r.TxHash != "" {
		t.Fatal("incorrect quote", r)
	}
	for _, maxWei := range []string{"", "0", "01", "-1", "1e23", "1", "0" + units(2)} {
		q := request("fund")
		q.MaxWei = maxWei
		if _, err := w.Execute(t.Context(), q); !errors.Is(err, ErrLimit) {
			t.Fatalf("invalid cap %s %v", maxWei, err)
		}
	}
	if c.sends != 0 || readJournal(t, w).Pending != nil {
		t.Fatal("read or refused request submitted a payment")
	}
}
