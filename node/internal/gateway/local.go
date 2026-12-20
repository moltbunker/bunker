// Package gateway provides opt-in loopback browser and Unix socket readers.
// Only the CLI has a daemon credential and chooses the destination.
package gateway

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"bunker.local/node/internal/runtime/paper"
	"golang.org/x/net/netutil"
	"golang.org/x/time/rate"
)

//go:embed reader/index.html
var page []byte

//go:embed reader/reader.css
var stylesheet []byte

//go:embed reader/reader.js
var script []byte

// Serve opens one disposable application origin. The fragment is a temporary
// public-read capability. It never travels in a request target, cookie or log.
func Serve(ctx context.Context, query func(context.Context, string, string) (string, error), announce func(string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l, err := new(net.ListenConfig).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	host := net.JoinHostPort(strings.ToLower(rand.Text())+".localhost", strconv.Itoa(l.Addr().(*net.TCPAddr).Port))
	return serveBrowser(ctx, l, host, query, announce)
}

func serveBrowser(ctx context.Context, l net.Listener, host string, query func(context.Context, string, string) (string, error), announce func(string) error) error {
	var key [24]byte
	rand.Read(key[:])
	token := base64.RawURLEncoding.EncodeToString(key[:])
	return serveHTTP(ctx, l, newHandler(host, token, query), func() error {
		return announce("http://" + host + "/#" + token)
	})
}

func serveHTTP(ctx context.Context, l net.Listener, handler http.Handler, announce func() error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	server := &http.Server{
		Handler: handler, BaseContext: func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 18 * time.Second,
		IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192, DisableGeneralOptionsHandler: true,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if err := announce(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(netutil.LimitListener(l, 16)) }()
	select {
	case <-ctx.Done():
		drain, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		if err := server.Shutdown(drain); err != nil {
			_ = server.Close()
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case err := <-done:
		cancel()
		_ = server.Close()
		return err
	}
}

func newHandler(host, token string, query func(context.Context, string, string) (string, error)) http.Handler {
	read := queryHandler(query)
	origin := "http://" + host
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secureHeaders(w.Header())
		if r.Host != host || r.URL.IsAbs() || r.RequestURI != r.URL.Path || !direct(r.Header) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodGet {
			if r.ContentLength != 0 || len(r.Header.Values("Origin")) != 0 && !exact(r.Header, "Origin", origin) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			asset(w, r)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/search" && r.URL.Path != "/document" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		keys := r.Header.Values("X-Bunker-Session")
		if !exact(r.Header, "Origin", origin) || !exact(r.Header, "Sec-Fetch-Site", "same-origin") ||
			len(keys) != 1 || subtle.ConstantTimeCompare([]byte(keys[0]), []byte(token)) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if len(r.Header.Values("Content-Type")) != 1 || !strings.EqualFold(r.Header.Get("Content-Type"), "text/plain;charset=utf-8") {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		read.ServeHTTP(w, r)
	})
}

// Each transport checks its own authorization and exact route first.
func queryHandler(query func(context.Context, string, string) (string, error)) http.Handler {
	slots := make(chan struct{}, 2)
	requests := rate.NewLimiter(4, 16)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const maxInput = 4096
		if r.ContentLength < 0 || r.ContentLength > maxInput {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxInput))
		route := r.URL.Path[1:]
		if err != nil || len(raw) == 0 || len(raw) != int(r.ContentLength) || !paper.ValidInput(route, raw) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !requests.Allow() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		if ctx.Err() != nil {
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		result, err := query(ctx, route, string(raw))
		switch {
		case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
			w.WriteHeader(http.StatusGatewayTimeout)
		case errors.Is(err, paper.ErrMissing):
			w.WriteHeader(http.StatusNotFound)
		case errors.Is(err, paper.ErrBusy):
			w.WriteHeader(http.StatusTooManyRequests)
		case err != nil || !paper.ValidReply(route, []byte(result)):
			w.WriteHeader(http.StatusBadGateway)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(struct {
				Reply string `json:"reply"`
			}{result})
		}
	})
}

func exact(h http.Header, name, want string) bool {
	values := h.Values(name)
	return len(values) == 1 && values[0] == want
}

func direct(h http.Header) bool {
	for name := range h {
		switch name {
		case "Forwarded", "Authorization", "Proxy-Authorization", "Upgrade", "Content-Encoding", "Cookie":
			return false
		}
		if strings.HasPrefix(name, "X-Forwarded-") {
			return false
		}
	}
	return true
}

func secureHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; worker-src 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
}

func asset(w http.ResponseWriter, r *http.Request) {
	var body []byte
	var kind string
	switch r.URL.Path {
	case "/":
		kind, body = "text/html; charset=utf-8", page
	case "/reader.css":
		kind, body = "text/css; charset=utf-8", stylesheet
	case "/reader.js":
		kind, body = "text/javascript; charset=utf-8", script
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", kind)
	_, _ = w.Write(body)
}
