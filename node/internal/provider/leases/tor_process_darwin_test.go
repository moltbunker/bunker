//go:build integration && darwin && cgo

package leases

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/tor"
)

func TestDaemonOfflineTorAdapter(t *testing.T) {
	if os.Getenv("BUNKER_TEST_TOR_OFFLINE") != "1" {
		t.Skip("set BUNKER_TEST_TOR_OFFLINE=1 to run the installed Tor binary without networking")
	}
	testReaderAdapter(t, []string{"--tor-offline"}, func(reader *stageProcess, ctx context.Context, line []byte) string {
		var ready struct {
			URL          string    `json:"url"`
			Expires      time.Time `json:"expires_at"`
			Generation   string    `json:"generation"`
			TorOffline   bool      `json:"tor_offline"`
			LoopbackPort uint16    `json:"loopback_port"`
		}
		decoder := json.NewDecoder(strings.NewReader(string(line)))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&ready) != nil || !ready.TorOffline || ready.LoopbackPort < 1024 ||
			ready.Generation != reader.generation || !ready.Expires.After(time.Now()) {
			t.Fatal("invalid offline reader session")
		}
		u, err := url.Parse(ready.URL)
		if err != nil || !tor.ValidHost(u.Host) || len(u.Fragment) != 32 || u.Scheme != "http" {
			t.Fatal("invalid offline onion origin")
		}
		port := strconv.Itoa(int(ready.LoopbackPort))
		// Exercise the forwarded HTTP hop directly. The dial target is always
		// numeric loopback. Never use a proxy, resolve an onion or follow a redirect.
		transport := &http.Transport{DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		post := func(route, term, host string, status int, reply string) {
			t.Helper()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://127.0.0.1:"+port+"/"+route, strings.NewReader(term))
			if err != nil {
				t.Fatal("cannot create local reader request")
			}
			req.Host = host
			req.Header.Set("Origin", "http://"+host)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("X-Bunker-Session", u.Fragment)
			req.Header.Set("Content-Type", "text/plain;charset=utf-8")
			res, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal("offline reader unavailable")
			}
			defer res.Body.Close()
			data, err := io.ReadAll(io.LimitReader(res.Body, 1024))
			if err != nil || res.StatusCode != status || strings.TrimSpace(string(data)) != reply {
				t.Fatal("unexpected response from offline reader", route, res.StatusCode)
			}
		}
		post("search", "search", "localhost", http.StatusBadRequest, "")
		post("manage", "stop", u.Host, http.StatusNotFound, "")
		post("search", "search", u.Host, http.StatusOK, `{"reply":"p002\np003"}`)
		post("document", "p002", u.Host, http.StatusOK, `{"reply":"Encrypted search"}`)
		return port
	})
}
