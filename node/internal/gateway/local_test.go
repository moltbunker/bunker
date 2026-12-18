package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/runtime/paper"
)

const (
	readerHost    = "127.0.0.1:41237"
	readerSession = "aBcd1234-efgH567_ijkL890mnopQRst"
)

func readerPost(path, input string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(input))
	r.Host = readerHost
	r.Header.Set("Origin", "http://"+readerHost)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("X-Bunker-Session", readerSession)
	r.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	return r
}

func serveWithoutQuery(t *testing.T, r *http.Request) *httptest.ResponseRecorder {
	h := newHandler(readerHost, readerSession, func(context.Context, string, string) (string, error) {
		t.Error("unexpected query")
		return "", nil
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestReaderNavigation(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Host = readerHost
	w := serveWithoutQuery(t, r)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("navigation returned %d with headers %v", w.Code, w.Header())
	}
}

func TestReaderBoundedCancellation(t *testing.T) {
	active := make(chan struct{}, 2)
	done := make(chan int, 2)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	h := newHandler(readerHost, readerSession, func(ctx context.Context, route, input string) (string, error) {
		if input == "hold" {
			active <- struct{}{}
			<-ctx.Done()
			return "p002", ctx.Err()
		}
		switch input {
		case "busy":
			return "", paper.ErrBusy
		case "lost":
			return "", errors.New("private transport context")
		case "invalid":
			return "unverified reply", nil
		}
		return "p002", nil
	})
	post := func(input string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, readerPost("/search", input))
		if w.Code != 200 && w.Body.Len() != 0 {
			t.Error("disclosed a failed reply")
		}
		return w.Code
	}
	for range 2 {
		go func() {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, readerPost("/search", "hold").WithContext(ctx))
			if w.Body.Len() != 0 {
				t.Error("disclosed cancelled reply")
			}
			done <- w.Code
		}()
	}
	for range 2 {
		select {
		case <-active:
		case <-ctx.Done():
			t.Fatal("failed to admit two reads")
		}
	}
	if post("third") != 429 {
		t.Fatal("unbounded read admission")
	}
	cancel()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for range 2 {
		select {
		case code := <-done:
			if code != 504 {
				t.Error("expected interrupted read", code)
			}
		case <-timer.C:
			t.Fatal("read ignored cancellation")
		}
	}
	if post("busy") != 429 || post("lost") != 502 || post("invalid") != 502 || post("fresh") != 200 {
		t.Fatal("reader failed to recover or exposed an unchecked response")
	}
}

func TestReaderQueries(t *testing.T) {
	for _, tc := range []struct{ route, input, reply string }{
		{"search", "search", "p002\np003"},
		{"document", "p002", "Encrypted search"},
	} {
		t.Run(tc.route, func(t *testing.T) {
			calls := 0
			h := newHandler(readerHost, readerSession, func(_ context.Context, route, input string) (string, error) {
				calls++
				if route != tc.route || input != tc.input {
					t.Errorf("unexpected query %q with input %q", route, input)
				}
				return tc.reply, nil
			})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, readerPost("/"+tc.route, tc.input))
			var got map[string]string
			err := json.Unmarshal(w.Body.Bytes(), &got)
			if calls != 1 || w.Code != http.StatusOK || err != nil || len(got) != 1 || got["reply"] != tc.reply {
				t.Fatalf("calls=%d, status=%d, body=%q, decode error=%v", calls, w.Code, w.Body, err)
			}
		})
	}
}

func TestReaderRejections(t *testing.T) {
	check := func(t *testing.T, r *http.Request) {
		t.Helper()
		w := serveWithoutQuery(t, r)
		if w.Code/100 != 4 || w.Header().Values("Access-Control-Allow-Origin") != nil {
			t.Fatalf("rejection returned %d with headers %v", w.Code, w.Header())
		}
	}
	for name, request := range map[string]*http.Request{
		"unknown route":  readerPost("/manage", "search"),
		"trailing slash": readerPost("/search/", "search"),
		"encoded alias":  readerPost("/%73earch", "search"),
		"query string":   readerPost("/search?x=1", "search"),
		"oversized":      readerPost("/search", strings.Repeat("x", 4097)),
		"invalid UTF-8":  readerPost("/search", "\xff"),
	} {
		t.Run(name, func(t *testing.T) { check(t, request) })
	}
	for name, change := range map[string]func(*http.Request){
		"host alias":       func(r *http.Request) { r.Host = "localhost:41237" },
		"foreign origin":   func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:41238") },
		"missing origin":   func(r *http.Request) { r.Header.Del("Origin") },
		"forwarded":        func(r *http.Request) { r.Header.Set("Forwarded", "host=example.org") },
		"forwarded host":   func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "example.org") },
		"cross site":       func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"missing site":     func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") },
		"missing session":  func(r *http.Request) { r.Header.Del("X-Bunker-Session") },
		"wrong session":    func(r *http.Request) { r.Header.Set("X-Bunker-Session", "Z"+readerSession[1:]) },
		"wrong media type": func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		"get":              func(r *http.Request) { r.Method = http.MethodGet },
		"preflight":        func(r *http.Request) { r.Method = http.MethodOptions },
	} {
		t.Run(name, func(t *testing.T) {
			r := readerPost("/document", "p002")
			change(r)
			check(t, r)
		})
	}
}
