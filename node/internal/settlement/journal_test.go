package settlement

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/chain/base"
)

// The fake is one payer's canonical ledger, kept across daemon restarts.
// Send checks the durable nonce claim before applying the external effect.
type paymentChain struct {
	path                    string
	cfg                     base.Config
	orders                  map[string]base.Summary
	mined                   []entry
	allowance               string
	sends, recoveries       int
	lose, interrupt, reject string
}

func (c *paymentChain) Summary(_ context.Context, id string) (base.Summary, error) {
	if s, ok := c.orders[id]; ok {
		return s, nil
	}
	return base.Summary{ObservedAt: 100, Deposited: "0", Spent: "0", Refunded: "0", HourlyPerSlot: "0"}, nil
}

func (c *paymentChain) Balance(_ context.Context, addr string) (string, error) {
	if addr != c.cfg.Payer {
		return "", base.ErrCall
	}
	return "1000000000000000000000", nil
}

func (c *paymentChain) Allowance(context.Context) (string, error) { return c.allowance, nil }
func (c *paymentChain) Nonce(context.Context) (uint64, error)     { return uint64(len(c.mined)), nil }

func (c *paymentChain) Recover(_ context.Context, call base.Call, nonce uint64) (base.Receipt, error) {
	c.recoveries++
	if nonce == uint64(len(c.mined)) {
		return base.Receipt{}, base.ErrUnsent
	}
	if nonce > uint64(len(c.mined)) || c.mined[nonce].Call != call {
		return base.Receipt{}, base.ErrConflict
	}
	return c.mined[nonce].Receipt, nil
}

func (c *paymentChain) Verify(_ context.Context, call base.Call, nonce uint64, r base.Receipt) error {
	if nonce >= uint64(len(c.mined)) || c.mined[nonce].Call != call || c.mined[nonce].Receipt != r {
		return base.ErrReceipt
	}
	return nil
}

// Three slots at ten BUNKER per slot-hour. Quotes and journal amounts
// deliberately exceed uint64, even for one hour.
func units(hours uint64) string { return fmt.Sprintf("%d000000000000000000", 30*hours) }

func (c *paymentChain) Send(_ context.Context, call base.Call, nonce uint64) (base.Receipt, error) {
	c.sends++
	var disk journal
	if readJSON(c.path, maxJournal, &disk) != nil || disk.Pending == nil || disk.Pending.Call != call || disk.Pending.Nonce != nonce {
		return base.Receipt{}, errors.New("submitted without a durable nonce claim")
	}
	if nonce != uint64(len(c.mined)) {
		return base.Receipt{}, base.ErrConflict
	}
	if call.Action == c.interrupt {
		c.interrupt = ""
		return base.Receipt{}, base.ErrPending
	}
	if call.Action == c.reject {
		c.reject = ""
		return base.Receipt{}, errors.Join(base.ErrUnsent, base.ErrCall)
	}
	s := c.orders[call.ID]
	switch call.Action {
	case "approve":
		c.allowance = call.Amount
	case "reserve", "extend":
		if c.allowance != call.Amount || call.Amount != units(uint64(call.Hours)) {
			return base.Receipt{}, base.ErrCall
		}
		if call.Action == "reserve" {
			if s.Status != 0 {
				return base.Receipt{}, base.ErrCall
			}
			s = base.Summary{Owner: c.cfg.Payer, Release: call.Release, Providers: c.cfg.Providers, HourlyPerSlot: c.cfg.HourlyPerSlot,
				ObservedAt: 100, Status: 1, Spent: "0", Refunded: "0"}
		} else if s.Status != 2 {
			return base.Receipt{}, base.ErrCall
		}
		c.allowance = "0"
		s.Hours += uint64(call.Hours)
		s.Deposited = units(s.Hours)
	case "activate":
		if s.Status != 1 {
			return base.Receipt{}, base.ErrCall
		}
		s.Status, s.StartedAt = 2, s.ObservedAt
	case "refund":
		if s.Status != 1 && s.Status != 2 {
			return base.Receipt{}, base.ErrCall
		}
		s.Status, s.Refunded = 3, s.Deposited
	default:
		return base.Receipt{}, base.ErrCall
	}
	if call.Action != "approve" {
		c.orders[call.ID] = s
	}
	r := base.Receipt{Hash: fmt.Sprintf("0x%064x", nonce+1), BlockHash: fmt.Sprintf("0x%064x", nonce+100), Block: nonce + 1}
	c.mined = append(c.mined, entry{Call: call, Nonce: nonce, Receipt: r})
	if call.Action == c.lose {
		c.lose = ""
		return base.Receipt{}, base.ErrPending
	}
	return r, nil
}

// Reopening discards all local memory. Only the on-disk journal and the
// remote ledger survive. No network connection or signer is needed here.
func (c *paymentChain) reopen() *Wallet {
	return &Wallet{chain: c, cfg: c.cfg, path: c.path, slot: make(chan struct{}, 1)}
}

func paymentFixture(t *testing.T) (*Wallet, *paymentChain) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	addr := func(d string) string { return "0x" + strings.Repeat(d, 40) }
	cfg := base.Config{
		Payer: addr("1"), Token: addr("2"), Escrow: addr("3"), Providers: [3]string{addr("4"), addr("5"), addr("6")},
		Genesis: "0x" + strings.Repeat("a", 64), TokenHash: "0x" + strings.Repeat("b", 64), EscrowHash: "0x" + strings.Repeat("c", 64),
		HourlyPerSlot: "10000000000000000000",
	}
	c := &paymentChain{path: filepath.Join(dir, journalName), cfg: cfg, orders: make(map[string]base.Summary), allowance: "0"}
	w := c.reopen()
	if err := w.save(&journal{Config: cfg, Orders: map[string]entry{}}); err != nil {
		t.Fatal(err)
	}
	return w, c
}

func request(action string) Request {
	q := Request{Action: action, Agent: [32]byte{1}, Release: [32]byte{2}, Expires: time.Now().Add(24 * time.Hour).Unix()}
	switch action {
	case "fund", "quote":
		q.Draft, q.Hours, q.MaxWei = true, 2, units(2)
	case "extend":
		q.Hours, q.MaxWei = 5, units(3)
	case "refund":
		q.Stopped = true
	}
	return q
}

func execute(t *testing.T, w *Wallet, action string) Result {
	t.Helper()
	r, err := w.Execute(t.Context(), request(action))
	if err != nil {
		t.Fatalf("%s: %v", action, err)
	}
	return r
}

func readJournal(t *testing.T, w *Wallet) *journal {
	t.Helper()
	j, err := w.load()
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestMinedAcknowledgementLostAcrossRestart(t *testing.T) {
	for _, tc := range []struct {
		lost, action  string
		setup         []string
		status, hours uint64
	}{
		{"approve", "fund", nil, 0, 0},
		{"reserve", "fund", nil, 1, 2},
		{"activate", "activate", []string{"fund"}, 2, 2},
		{"extend", "extend", []string{"fund", "activate"}, 2, 5},
		{"refund", "refund", []string{"fund", "activate", "extend"}, 3, 5},
	} {
		t.Run(tc.lost, func(t *testing.T) {
			w, c := paymentFixture(t)
			for _, action := range tc.setup {
				execute(t, w, action)
			}
			c.lose = tc.lost
			if _, err := w.Execute(t.Context(), request(tc.action)); !errors.Is(err, base.ErrPending) {
				t.Fatal(err)
			}
			p := readJournal(t, w).Pending
			if p == nil || p.Call.Action != tc.lost || p.Nonce+1 != uint64(len(c.mined)) {
				t.Fatalf("missing nonce claim %+v", p)
			}
			sent := c.sends
			w = c.reopen()
			status := execute(t, w, "status")
			if status.Summary.Status != tc.status || status.Summary.Hours != tc.hours || c.sends != sent || c.recoveries != 1 {
				t.Fatalf("recovery %+v, sends %d, lookups %d", status, c.sends, c.recoveries)
			}
			j := readJournal(t, w)
			if j.Pending != nil {
				t.Fatal("already mined payment remains pending")
			}
			if tc.lost == "approve" {
				if j.Approval == nil || j.Approval.Receipt != c.mined[p.Nonce].Receipt || status.Allowance != units(2) {
					t.Fatal("approval lost")
				}
				sent++ // Requesting funding now consumes the recovered approval exactly once.
			} else if j.Approval != nil || j.Orders[p.Call.ID].Receipt != c.mined[p.Nonce].Receipt {
				t.Fatal("mined receipt was not recorded")
			}
			retry := execute(t, c.reopen(), tc.action)
			if c.sends != sent || c.allowance != "0" || readJournal(t, w).Approval != nil {
				t.Fatal("replayed a settled payment")
			}
			if tc.lost == "refund" && retry.Summary.Refunded != units(5) {
				t.Fatal("incorrect refund")
			}
		})
	}
}

func TestConcurrentDuplicatePayerOperations(t *testing.T) {
	w, c := paymentFixture(t)
	for _, tc := range []struct {
		action string
		sends  int
		status uint64
	}{{"fund", 2, 1}, {"activate", 3, 2}, {"extend", 5, 2}, {"refund", 6, 3}} {
		var wg sync.WaitGroup
		start := make(chan struct{})
		q := request(tc.action)
		for range 8 {
			wg.Go(func() {
				<-start
				r, err := w.Execute(t.Context(), q)
				if err != nil || r.Summary.Status != tc.status {
					t.Errorf("%s returned %d %v", tc.action, r.Summary.Status, err)
				}
			})
		}
		close(start)
		wg.Wait()
		if c.sends != tc.sends || len(c.mined) != tc.sends || readJournal(t, w).Pending != nil {
			t.Fatalf("%s submitted %d calls, mined %d", tc.action, c.sends, len(c.mined))
		}
	}
	if c.mined[4].Call.Hours != 3 || c.mined[4].Call.Amount != units(3) {
		t.Fatal("extension used total instead of additional hours")
	}
}

func TestPreflightFailureCanRevokeAndRefund(t *testing.T) {
	for _, action := range []string{"fund", "extend"} {
		t.Run(action, func(t *testing.T) {
			w, c := paymentFixture(t)
			c.reject = "reserve"
			if action == "extend" {
				c.reject = "extend"
				execute(t, w, "fund")
				execute(t, w, "activate")
			}
			if _, err := w.Execute(t.Context(), request(action)); !errors.Is(err, base.ErrUnsent) {
				t.Fatal(err)
			}
			j := readJournal(t, w)
			if j.Pending != nil || j.Approval == nil || c.allowance != request(action).MaxWei {
				t.Fatal("wrong state after preflight refusal")
			}
			before := len(c.mined)
			r := execute(t, c.reopen(), "refund")
			if len(c.mined) <= before {
				t.Fatal("allowance was not revoked")
			}
			revoke := c.mined[before].Call
			if revoke.Action != "approve" || revoke.Amount != "0" || r.Allowance != "0" || readJournal(t, w).Approval != nil {
				t.Fatal("unconsumed approval remains")
			}
			if action == "extend" && r.Summary.Refunded != units(2) {
				t.Fatal("original lease was not refunded")
			}
			if action == "fund" && r.Summary.Status != 0 {
				t.Fatal("unexpected funded reservation")
			}
		})
	}
}

func TestPendingNonceConflictSurvivesRestart(t *testing.T) {
	w, c := paymentFixture(t)
	c.interrupt = "reserve"
	if _, err := w.Execute(t.Context(), request("fund")); !errors.Is(err, base.ErrPending) {
		t.Fatal(err)
	}
	p := readJournal(t, w).Pending
	if p == nil {
		t.Fatal("missing reservation claim")
	}
	other := *p
	other.Call.ID = c.cfg.Genesis
	c.mined = append(c.mined, other)
	sends := c.sends
	for _, action := range []string{"status", "fund", "refund"} {
		if _, err := c.reopen().Execute(t.Context(), request(action)); !errors.Is(err, base.ErrConflict) {
			t.Fatalf("%s ignored the conflicting nonce %v", action, err)
		}
		if got := readJournal(t, w).Pending; got == nil || *got != *p || c.sends != sends {
			t.Fatal("conflict replaced a durable claim")
		}
	}
}

func TestJournalRefusesProfileChanges(t *testing.T) {
	w, c := paymentFixture(t)
	if _, err := Open(t.Context(), filepath.Dir(c.path), ""); !errors.Is(err, ErrJournal) {
		t.Fatal("silently disabled payments", err)
	}
	w.cfg.HourlyPerSlot = "1"
	if _, err := w.Execute(t.Context(), request("fund")); !errors.Is(err, ErrJournal) {
		t.Fatal("accepted a different price", err)
	}
	if err := os.Chmod(c.path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := c.reopen().Execute(t.Context(), request("fund")); !errors.Is(err, ErrJournal) || c.sends != 0 {
		t.Fatal("accepted a shared journal", err)
	}
}
