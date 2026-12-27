package creations

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClient(t *testing.T) {
	t.Setenv("BUNKER_CREATIONS_PORT", "14310")
	t.Setenv("BUNKER_SENTINEL", "hidden")
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	c := Client{Binary: filepath.Join(dir, "bunker")}
	fixture := func(script string) {
		t.Helper()
		err := os.WriteFile(c.Binary, []byte("#!/bin/sh\n"+script+"\n"), 0700)
		if err != nil {
			t.Fatal(err)
		}
	}
	fixture(`test "$#" = 2 && test "$1" = creations && test "$2" = request && test -z "$BUNKER_SENTINEL" || exit 1
 test "$BUNKER_CREATIONS_PORT" = 14310 && test "$(/bin/cat)" = '{"version":1,"action":"drafts"}' || exit 2
 echo '{"version":1,"action":"drafts"}'`)
	if _, err := c.Request(t.Context(), Request{Action: Drafts}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []Request{{Action: "discard"}, {Action: Drafts, ID: "field"}, {Action: Claim, Account: "0x" + strings.Repeat("0", 40)}} {
		if _, err := c.Request(t.Context(), q); err != ErrInvalid {
			t.Fatal("accepted invalid request", err)
		}
	}
	for _, raw := range []string{`{"version":1,"action":"resume"}`, `{"version":1,"action":"drafts","action":"drafts"}`,
		`{"version":1,"action":"drafts","reviewUrl":"https://example.invalid/"}`, `{}{}`} {
		fixture("/bin/cat >/dev/null\necho '" + raw + "'")
		if _, err := c.Request(t.Context(), Request{Action: Drafts}); err != ErrProtocol {
			t.Fatal("accepted invalid reply", err)
		}
	}
	fixture("exec /bin/sleep 3")
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer cancel()
	if _, err := c.Request(ctx, Request{Action: Drafts}); err != context.DeadlineExceeded {
		t.Fatal("deadline lost", err)
	}
}

func TestClaimReview(t *testing.T) {
	q := Request{Action: Claim, Account: "0x" + strings.Repeat("1", 40), PoolID: "0x" + strings.Repeat("2", 64)}
	r := Result{Version: 1, Action: Claim, ReviewURL: "http://127.0.0.1:14310/#/admin/" + q.PoolID + "/fees",
		Markets: []Market{{Creator: q.Account, PoolID: q.PoolID, AgentID: "0x" + strings.Repeat("3", 64),
			Token: "0x" + strings.Repeat("4", 40), Name: "Nova", Symbol: "NV", Earned: "0.000000000000000001", Claimed: "0", Claimable: "0.000000000000000001"}}}
	if !r.matches(q, "14310") {
		t.Fatal("valid review rejected")
	}
	r.Markets[0].Claimable = "0.000"
	if r.matches(q, "14310") {
		t.Fatal("empty claim accepted")
	}
	r.Markets[0].Claimable = r.Markets[0].Earned
	r.ReviewURL = strings.Replace(r.ReviewURL, q.PoolID, "another", 1)
	if r.matches(q, "14310") {
		t.Fatal("different review target accepted")
	}
}

func TestInstalledCLI(t *testing.T) {
	c := Client{Binary: os.Getenv("BUNKER_CREATIONS_TEST_BINARY")}
	if c.Binary == "" {
		t.Skip("set by the local Creations rehearsal")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("BUNKER_CREATIONS_PORT", "14310")
	run := func(req Request) Result {
		t.Helper()
		r, err := c.Request(t.Context(), req)
		if err != nil {
			t.Fatal(req.Action, err)
		}
		return r
	}
	q := Request{Action: Prepare, Agent: "3-stars", Symbol: "PULS", Name: "Pulsar Scout", Description: "Read & compare", Category: "Research"}
	r := run(q)
	if r.ReviewURL != run(q).ReviewURL || len(run(Request{Action: Drafts}).Drafts) != 1 || run(Request{Action: Resume, ID: r.Drafts[0].ID}).ReviewURL != r.ReviewURL {
		t.Fatal("draft not stable")
	}
	if os.Getenv("BUNKER_CREATIONS_ORIGIN") == "http://127.0.0.1:14532" {
		q.Name = "Local pulse"
		d := run(q).Drafts[0]
		req := Request{Action: Launch, ID: d.ID, Account: "0x" + strings.Repeat("1", 40)}
		review := run(req)
		req.Action = LaunchStatus
		status := run(req)
		if review.AgentID != status.AgentID || status.Status != "finalized" {
			t.Fatal("wrong launch")
		}
	}
	if account := os.Getenv("BUNKER_CREATIONS_TEST_ACCOUNT"); account != "" {
		for _, action := range []Action{List, Earnings, Activity} {
			run(Request{Action: action, Account: account})
		}
		if pool := os.Getenv("BUNKER_CREATIONS_TEST_POOL"); pool != "" {
			run(Request{Action: Claim, Account: account, PoolID: pool})
		}
	}
}
