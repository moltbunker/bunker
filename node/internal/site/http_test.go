//go:build linux || (darwin && cgo)

package site

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func request(t *testing.T, h http.Handler, method, uri string, status int, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, uri, nil)
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	response := httptest.NewRecorder()
	h.ServeHTTP(response, r)
	if response.Code != status {
		t.Fatalf("%s %s got %d want %d", method, uri, response.Code, status)
	}
	return response
}

func TestStaticHTTP(t *testing.T) {
	m, _, fetch := fixture(t)
	h, err := Handler(m, fetch)
	if err != nil {
		t.Fatal(err)
	}
	m.Files[0].Chunks[0] = "changed"
	home := request(t, h, "GET", "/", 200)
	if !strings.HasPrefix(home.Body.String(), "<!doctype html>") || home.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
		home.Header().Get("Content-Security-Policy") == "" || home.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing HTML or response protections")
	}
	request(t, h, "GET", "/index.html", 304, "If-None-Match", home.Header().Get("ETag"))
	request(t, h, "GET", "/about", 200)
	if got := request(t, h, "GET", "/docs?x=y", 308).Header().Get("Location"); got != "/docs/?x=y" {
		t.Fatalf("bad location %q", got)
	}
	request(t, h, "GET", "/docs/", 200)
	request(t, h, "GET", "/empty.txt", 200)
	request(t, h, "GET", "/missing", 404)
	request(t, h, "GET", "/index.html/", 404)
	request(t, h, "GET", "/assets/../index.html", 404)
	request(t, h, "GET", "/assets%2ftheme.css", 400)
	request(t, h, "GET", "/assets/theme.css", 403, "Origin", "https://example.test")
	request(t, h, "GET", "/assets/theme.css", 403, "Sec-Fetch-Site", "cross-site")
	request(t, h, "POST", "/", 405)
	css := request(t, h, "GET", "/assets/theme.css?q=v", 200)
	if !strings.HasPrefix(css.Header().Get("Content-Type"), "text/css") || css.Body.String() != "body {color:red}" {
		t.Fatal("stylesheet differs")
	}
}

func TestRanges(t *testing.T) {
	m, _, fetch := fixture(t)
	chunks := 0
	h, err := Handler(m, func(ctx context.Context, offset int64, length int) ([]byte, error) {
		chunks++
		return fetch(ctx, offset, length)
	})
	if err != nil {
		t.Fatal(err)
	}
	const url = "/assets/red%20dot.png"
	want := strings.Repeat("1234567", 180000)
	n := strconv.Itoa(len(want))
	head := request(t, h, "HEAD", url, 200)
	if head.Header().Get("Content-Length") != n || head.Body.Len() != 0 || chunks != 0 {
		t.Fatal("incorrect HEAD")
	}
	r := request(t, h, "GET", url, 206, "Range", "bytes=131070-131074")
	if chunks != 2 || r.Body.String() != want[131070:131075] || r.Header().Get("Content-Range") != "bytes 131070-131074/"+n {
		t.Fatal("incorrect cross-chunk range")
	}
	if request(t, h, "GET", url, 206, "Range", "bytes=-3").Body.String() != want[len(want)-3:] {
		t.Fatal("incorrect suffix")
	}
	request(t, h, "GET", url, 206, "Range", "bytes=1259998-")
	for _, s := range []string{"bytes=0-1,2-3", "bytes=-0", "bytes=3-1", "bytes=1260000-", "bytes=18446744073709551616-"} {
		if request(t, h, "GET", url, 416, "Range", s).Header().Get("Content-Range") != "bytes */"+n {
			t.Fatal("invalid range")
		}
	}
	result := request(t, h, "GET", url, 200, "Range", "bytes=0-1", "If-Range", "\"other\"")
	if result.Body.String() != want || result.Header().Get("Content-Type") != "image/png" {
		t.Fatal("full image differs")
	}
}

func TestFailedReadsNeverReturnAPrefix(t *testing.T) {
	m, data, fetch := fixture(t)
	bad := int64(bytes.LastIndex(data, []byte("1234567")) + 6)
	for _, reason := range []string{"changed", "truncated", "missing"} {
		h, err := Handler(m, func(ctx context.Context, offset int64, n int) ([]byte, error) {
			chunk, err := fetch(ctx, offset, n)
			if offset <= bad && offset+int64(n) > bad {
				switch reason {
				case "changed":
					chunk = bytes.Clone(chunk)
					chunk[bad-offset] ^= 1
				case "truncated":
					chunk = chunk[:len(chunk)-1]
				case "missing":
					return nil, errors.New("upstream unavailable")
				}
			}
			return chunk, err
		})
		if err != nil {
			t.Fatal(err)
		}
		const url = "/assets/red%20dot.png"
		whole := request(t, h, "GET", url, 502)
		partial := request(t, h, "GET", url, 502, "Range", "bytes=-9")
		if whole.Body.Len()+partial.Body.Len() != 0 || whole.Header().Get("ETag") != "" {
			t.Fatal("released bytes on a failed read")
		}
	}
}
