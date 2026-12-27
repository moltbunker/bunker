package creations

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func testAddress(n int) string { return fmt.Sprintf("0x%040x", n) }

func testDeployment() deployment {
	hash := func(s string) string { return hashHex([]byte(s)) }
	d := deployment{
		ChainID: sepoliaChain, Genesis: baseGenesis, ParentHeight: 10, ParentHash: hash("parent"),
		CheckpointHeight: 12, CheckpointHash: hash("checkpoint"), TermsHash: hash("test terms"), PlanDigest: hash("test setup"),
		Contracts:  map[string]string{"basePoolId": hash("base"), "usdcPoolId": hash("stable"), "treasury": testAddress(20), "verifier": testAddress(21)},
		CodeHashes: map[string]string{"installer": hash("installer"), "factory": hash("factory")},
		Installer:  testAddress(22), Factory: testAddress(23),
	}
	for i, role := range []string{"manager", "hook", "controller", "bunker", "router", "registry", "weth", "usdc", "escrow"} {
		d.Contracts[role] = testAddress(i + 1)
		d.CodeHashes[role] = hash(role)
	}
	d.Deployment = d.key()
	return d
}

func TestOperatorSettings(t *testing.T) {
	ctx := testHome(t)
	t.Setenv("BUNKER_CREATIONS_ORIGIN", "")
	t.Setenv("BUNKER_CREATIONS_DEPLOYMENT", "")
	pin := testDeployment().Deployment
	for _, origin := range []string{"http://example.org", "https://example.org/", "https://user@example.org", "https://example.org:443", "https://example.org?redirect", "http://127.0.0.1:4350", "https://localhost"} {
		if (launcher{origin, pin}).valid() {
			t.Fatal("unsafe origin", origin)
		}
	}
	if _, err := getLauncher(ctx); err == nil {
		t.Fatal("missing profile")
	}
	path, err := profilePath(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := launcher{"https://example.org", pin}
	b, _ := json.Marshal(want)
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := getLauncher(WithActor(ctx, "mcp")); err != nil || got != want {
		t.Fatal("profile not shared", err)
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := getLauncher(ctx); err == nil {
		t.Fatal("insecure file accepted")
	}
	t.Setenv("BUNKER_CREATIONS_ORIGIN", rehearsalOrigin)
	if _, err := getLauncher(ctx); err == nil {
		t.Fatal("partial override")
	}
	t.Setenv("BUNKER_CREATIONS_DEPLOYMENT", pin)
	r, err := Run(ctx, Request{Version: 1, Action: "launcher"})
	if err != nil || r.Origin != rehearsalOrigin || r.Deployment != pin || r.ChainID != 84532 {
		t.Fatal("override rejected", err)
	}
	if SetLauncher(ctx, want.Origin, pin) == nil {
		t.Fatal("mixed settings")
	}
	for _, extra := range []string{"origin", "deployment", "chainId", "actor", "signature"} {
		raw := fmt.Sprintf(`{"version":1,"action":"launch","id":"%032x","account":"%s","%s":"x"}`, 1, testAddress(42), extra)
		if _, err := Decode(strings.NewReader(raw)); err == nil {
			t.Fatal("accepted", extra)
		}
	}
	for _, action := range []string{"launch", "launch_status"} {
		if _, err := Run(ctx, Request{Version: 1, Action: action, Account: testAddress(0), ID: strings.Repeat("a", 32)}); err == nil {
			t.Fatal("zero issuer")
		}
	}
}

func TestVerifyV3(t *testing.T) {
	for _, mode := range []string{"valid", "old", "duplicate", "redirect", "wrong chain", "wrong contract", "wrong code", "wrong digest", "duplicate json", "trailing"} {
		t.Run(mode, func(t *testing.T) {
			d := testDeployment()
			meta := `<meta name="bunker-creations" content="3:84532:` + d.Deployment + `">`
			pin := d.Deployment
			switch mode {
			case "old":
				meta = `<meta name="bunker-creations" content="1">`
			case "duplicate":
				meta += meta
			case "wrong chain":
				d.ChainID = 31337
			case "wrong contract":
				d.Contracts["controller"] = testAddress(77)
			case "wrong code":
				d.CodeHashes["router"] = hashHex([]byte("other"))
			case "wrong digest":
				pin = hashHex([]byte("other"))
			}
			data, _ := json.Marshal(d)
			if mode == "duplicate json" {
				data = append([]byte(`{"ChainId":84532,`), data[1:]...)
			}
			if mode == "trailing" {
				data = append(data, []byte("{}")...)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Error("unexpected request")
				}
				switch r.URL.Path {
				case "/":
					if mode == "redirect" {
						http.Redirect(w, r, "/other", 302)
						return
					}
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					fmt.Fprint(w, "<head>"+meta+"</head>")
				case "/api/v1/base/wallet":
					w.Header().Set("Content-Type", "application/json")
					w.Write(data)
				default:
					t.Error("unexpected path")
				}
			}))
			defer server.Close()
			_, err := (launcher{server.URL, pin}).verify(t.Context())
			if (err == nil) != (mode == "valid") {
				t.Fatal("wrong verification result", err)
			}
		})
	}
}

func TestLaunchStatus(t *testing.T) {
	for _, mode := range []string{"not_found", "recent", "finalized", "paged", "stale", "wrong pool", "wrong issuer", "wrong name", "reorg", "repeat", "old recent", "wrong pin"} {
		t.Run(mode, func(t *testing.T) {
			d := testDeployment()
			account := testAddress(31)
			out := Result{Account: account, AgentID: agentID(d.Contracts["controller"], account, "PULS"), Drafts: []Draft{{Name: "Pulse", Symbol: "PULS"}}}
			now := time.Now().Unix()
			stale := mode == "stale"
			row := listing{AgentID: out.AgentID, Token: testAddress(32), Creator: account, Name: "Pulse", Symbol: "PULS", LaunchedAt: now - 5}
			row.PoolID = d.poolID(row.Token)
			page := directory{ChainID: 84532, Deployment: d.Deployment, Stale: &stale, Confidence: "finalized-events", snapshot: snapshot{Block: 14, BlockTime: now - 3, BlockHash: hashHex([]byte("head")), Markets: []listing{row}}}
			var second directory
			switch mode {
			case "not_found":
				page.Markets = []listing{}
			case "stale":
			case "wrong pin":
				page.Deployment = d.ParentHash
			case "wrong pool":
				page.Markets[0].PoolID = d.ParentHash
			case "wrong issuer":
				page.Markets[0].Creator = testAddress(40)
			case "wrong name":
				page.Markets[0].Name = "Another"
			case "recent", "old recent":
				if mode == "recent" {
					page.Markets[0].LaunchedAt = now
				}
				page.Recent = &snapshot{Block: 16, BlockTime: now, BlockHash: hashHex([]byte("next")), Markets: page.Markets}
				page.Markets = []listing{}
			case "paged", "reorg", "repeat":
				second = page
				other := row
				other.Token = testAddress(33)
				other.PoolID = d.poolID(other.Token)
				other.AgentID = agentID(d.Contracts["controller"], account, "NEXT")
				page.Markets = []listing{other}
				page.After = other.PoolID
				if mode == "repeat" {
					second.Markets = page.Markets
				}
				if mode == "reorg" {
					second.BlockHash = d.ParentHash
				}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path != "/api/v1/base/markets" {
					t.Error("unexpected path")
				}
				if r.URL.RawQuery == "" {
					json.NewEncoder(w).Encode(page)
					return
				}
				if r.URL.RawQuery != "at="+page.BlockHash+"&after="+page.After {
					t.Error("missing block binding")
				}
				json.NewEncoder(w).Encode(second)
			}))
			defer server.Close()
			err := (launcher{server.URL, d.Deployment}).status(t.Context(), d, &out)
			switch mode {
			case "paged", "finalized", "recent", "not_found":
				want := mode
				if mode == "paged" {
					want = "finalized"
				}
				if err != nil || out.Status != want || (mode != "not_found" && (out.Token != row.Token || out.PoolID != row.PoolID)) {
					t.Fatal("status mismatch", err)
				}
			default:
				if err == nil {
					t.Fatal("invalid catalog")
				}
			}
		})
	}
}
