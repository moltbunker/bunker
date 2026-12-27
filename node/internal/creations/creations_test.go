package creations

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testHome(t *testing.T) context.Context {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BUNKER_CREATIONS_PORT", "")
	return WithHome(t.Context(), dir)
}

func TestDraftsRecoverAndIsolate(t *testing.T) {
	ctx := testHome(t)
	req := Request{Version: 1, Action: "prepare", Agent: "3-stars", Name: "Orbital Lens", Symbol: "LENS", Description: "α & β"}
	var wg sync.WaitGroup
	ids := make(chan string, 8)
	for range cap(ids) {
		wg.Go(func() {
			res, err := Run(ctx, req)
			if err != nil || len(res.Drafts) != 1 {
				t.Errorf("prepare failed: %v", err)
				return
			}
			ids <- res.Drafts[0].ID
		})
	}
	wg.Wait()
	close(ids)
	saved, err := Run(ctx, Request{Version: 1, Action: "drafts"})
	if err != nil || len(saved.Drafts) != 1 {
		t.Fatalf("expected one draft, got %v: %v", saved, err)
	}
	d := saved.Drafts[0]
	for id := range ids {
		if id != d.ID {
			t.Fatal("different draft IDs")
		}
	}
	if d.Agent != req.Agent || d.Category != "Other" {
		t.Fatal("agent or category changed")
	}
	resume := Request{Version: 1, Action: "resume", ID: d.ID}
	for _, actor := range []string{"mcp", "codex", "claude-code", "../local"} {
		if _, err := Run(WithActor(ctx, actor), resume); err == nil {
			t.Fatal("cross-client draft access")
		}
	}
	got, err := Run(ctx, resume)
	if err != nil || got.Drafts[0] != d {
		t.Fatal("draft not recovered", err)
	}
	frag, ok := strings.CutPrefix(got.ReviewURL, "http://127.0.0.1:4350/#/create?draft=")
	b, err := base64.RawURLEncoding.DecodeString(frag)
	var fields map[string]any
	if !ok || err != nil || json.Unmarshal(b, &fields) != nil || len(fields) != 5 || fields["name"] != d.Name || fields["description"] != d.Description || fields["symbol"] != d.Symbol || fields["category"] != "Other" || fields["version"] != float64(1) {
		t.Fatal("wrong public draft fields")
	}
	if _, err = Run(ctx, Request{Version: 1, Action: "discard", ID: d.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err = Run(ctx, resume); err == nil {
		t.Fatal("removed draft was returned")
	}
}

func TestDraftStorageRefusals(t *testing.T) {
	ctx := testHome(t)
	req := Request{Version: 1, Action: "prepare", Name: "Pulsars", Symbol: "PULS"}
	result, err := Run(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	folder, err := draftFolder(ctx)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(folder, result.Drafts[0].ID+".json")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, append(data, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Run(ctx, req); err == nil {
		t.Fatal("non-canonical record reused")
	}
	other := filepath.Join(folder, "other")
	if err = os.Rename(file, other); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(other, file); err != nil {
		t.Fatal(err)
	}
	if _, err = Run(ctx, req); err == nil {
		t.Fatal("link accepted")
	}
	if err = os.Chmod(folder, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err = draftFolder(ctx); err == nil {
		t.Fatal("loose directory permissions accepted")
	}
}

func TestRequestBoundaries(t *testing.T) {
	for _, raw := range []string{
		`{"version":1,"action":"drafts","action":"claim"}`, `{"version":1,"Action":"drafts"}`,
		`{"version":1,"action":"drafts","token":""}`, `{"version":1,"action":"list","account":"0x0000000000000000000000000000000000000000"}`,
		`{"version":1,"action":"drafts"}{}`, `{"version":1,"action":"prepare","name":"A","symbol":"BUNK3R"}`,
		`{"version":1,"action":"prepare","name":"Ｍol-t","symbol":"SPACE"}`, `{"version":1,"action":"prepare","name":"ABC","symbol":"ETH"}`,
		`{"version":1,"action":"prepare","name":"A","symbol":"AC","description":"\u001b[0m"}`,
		`{"version":1,"action":"prepare","name":"A","symbol":"AA","category":null}`, strings.Repeat(" ", 8192) + `{"version":1,"action":"drafts"}`,
	} {
		if _, err := Decode(strings.NewReader(raw)); err == nil {
			t.Fatalf("unexpected input accepted %.80s", raw)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Run(ctx, Request{Action: "drafts", Version: 1}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	t.Setenv("BUNKER_CREATIONS_PORT", "9999")
	if _, err := Run(t.Context(), Request{Version: 1, Action: "drafts"}); err == nil {
		t.Fatal("arbitrary port accepted")
	}
}

func key(i int) string    { return fmt.Sprintf("0x%064x", i) }
func wallet(i int) string { return fmt.Sprintf("0x%040x", i) }

func examplePage(n int) catalogPage {
	p := catalogPage{ChainID: 31337, Block: 8, Revision: 3, BlockHash: key(5), PageVersion: "pin+1", Source: "postgresql", ObservedAt: time.Now().Unix()}
	p.Contracts.Controller = wallet(1)
	p.Contracts.Service = wallet(2)
	for i := 1; i <= n; i++ {
		p.Markets = append(p.Markets, publicMarket{PoolID: key(i), AgentID: key(i + 500), Token: wallet(i + 10), Creator: wallet(i),
			Name: "Star", Symbol: fmt.Sprintf("S%d", i), CreatorEarned: "1234567.000000000000000001", CreatorClaimed: "1234567", CreatorFees: "0.000000000000000001",
			eventRow: eventRow{Block: 3, Time: 5, Hash: key(i + 200)}})
	}
	return p
}

func TestCatalogHistoryAndClaim(t *testing.T) {
	p := examplePage(2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/state":
			if r.Method != "GET" || r.Header.Get("X-Launcher-View") != "catalog" {
				t.Error("wrong read")
			}
			json.NewEncoder(w).Encode(p)
		case "/api/v1/external/history":
			var q map[string]any
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&q) != nil || len(q) != 3 || q["blockHash"] != p.BlockHash || q["account"] != wallet(1) || q["revision"] != float64(p.Revision) {
				t.Error("history lost its checkpoint")
			}
			q["count"] = 2
			q["launches"] = []string{key(1)}
			q["claims"] = []eventRow{{Recipient: wallet(1), Hash: key(88), Block: 8, Time: 9}}
			q["trades"] = []eventRow{}
			q["activity"] = []eventRow{}
			json.NewEncoder(w).Encode(q)
		default:
			t.Error("unexpected request")
		}
	}))
	defer server.Close()
	for _, action := range []string{"list", "earnings", "activity", "claim"} {
		r := Request{Version: 1, Action: action, Account: wallet(1)}
		if action == "claim" {
			r.PoolID = key(1)
		}
		var out Result
		if err := readCatalog(t.Context(), r, server.URL, &out); err != nil {
			t.Fatal(err)
		}
		if action == "activity" {
			if len(out.Events) != 2 || out.Events[0].Kind != "claim" || out.Events[1].Kind != "launch" {
				t.Fatal("activity missing or out of order")
			}
		} else if len(out.Markets) != 1 || out.Markets[0].Claimable != "0.000000000000000001" {
			t.Fatal("ownership or precision error")
		}
		if action == "claim" && out.ReviewURL != server.URL+"/#/admin/"+r.PoolID+"/fees" {
			t.Fatal("claim route")
		}
	}
	for _, pool := range []string{key(2), key(3)} {
		if readCatalog(t.Context(), Request{Action: "claim", Account: wallet(1), PoolID: pool}, server.URL, &Result{}) == nil {
			t.Fatal("wrong creator")
		}
	}
}

func TestCatalogRejectsInvalidEvidence(t *testing.T) {
	for _, change := range []func(*catalogPage){
		func(p *catalogPage) { p.ChainID = 1 }, func(p *catalogPage) { p.ObservedAt -= 60 }, func(p *catalogPage) { p.Markets[0].CreatorFees = "0.1" },
		func(p *catalogPage) { p.Markets[0].CreatorFees = "0"; p.Markets[0].CreatorEarned = "1234567" },
		func(p *catalogPage) { p.Markets[0].Name = "invalid\nname" }, func(p *catalogPage) { p.Markets = append(p.Markets, p.Markets[0]) },
	} {
		p := examplePage(1)
		change(&p)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(p)
		}))
		var out Result
		err := readCatalog(t.Context(), Request{Action: "claim", Account: wallet(1), PoolID: key(1)}, server.URL, &out)
		server.Close()
		if err == nil || out.ReviewURL != "" {
			t.Fatal("invalid evidence produced review link")
		}
	}
}

func TestCatalogPagination(t *testing.T) {
	for _, changed := range []bool{false, true} {
		p := examplePage(101)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			page := p
			if r.URL.RawQuery == "" {
				next := 100
				page.NextOffset = &next
				page.Markets = p.Markets[:100]
			} else {
				if r.URL.Query().Get("version") != p.PageVersion || r.URL.Query().Get("offset") != "100" {
					t.Error("unbound cursor")
				}
				page.Markets = p.Markets[100:]
				if changed {
					page.Revision++
				}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(page)
		}))
		var out Result
		err := readCatalog(t.Context(), Request{Action: "list", Account: wallet(101)}, server.URL, &out)
		server.Close()
		if changed != (err != nil) || !changed && len(out.Markets) != 1 {
			t.Fatal("page consistency", err)
		}
	}
}
