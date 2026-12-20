//go:build (darwin && cgo) || linux

package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/routing"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/protobuf/proto"
)

func sessionAvailability(now time.Time) routing.Availability {
	a := roleSnapshot(false)
	offset := now.UnixMilli() - a.ObservedMS
	a.IssuedMS += offset
	a.HandoverMS += offset
	a.ObservedMS += offset
	a.EstimateMS += offset
	a.Reader.Last.CompletedMS += offset
	a.ExpiresMS = now.Add(20 * time.Minute).UnixMilli()
	return a
}

// Use a disposable control profile and a fake enrolled reader. The real
// authenticated stream and loopback listener run without contacting any peers.
func TestPublicReaderSession(t *testing.T) {
	for _, kind := range []string{"browser", "browser-short", "tor-offline"} {
		t.Run(kind, func(t *testing.T) {
			offline := kind == "tor-offline"
			if offline && os.Getenv("BUNKER_TEST_TOR_OFFLINE") != "1" {
				t.Skip("set BUNKER_TEST_TOR_OFFLINE=1 to run the installed Tor binary without networking")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			dir, err := os.MkdirTemp("", "bk-reader-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			dir, err = filepath.EvalSymlinks(dir)
			if err != nil {
				t.Fatal(err)
			}
			p, err := profile.OpenExisting(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			db, err := storage.Open(ctx, p.Dir())
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			a := sessionAvailability(time.Now())
			uri := fmt.Sprintf("bunker://%x/paper-index@%x", [32]byte{3}, a.Release)
			var calls atomic.Int32
			entered, cancelled := make(chan struct{}), make(chan struct{})
			reader := publicReadFunc(func(job context.Context, path, route string, input []byte, activation [32]byte) ([]byte, error) {
				calls.Add(1)
				if path != uri || route != "document" || activation != a.Activation {
					return nil, errors.New("changed scope")
				}
				switch string(input) {
				case "p002":
					return []byte("public answer"), nil
				case "p003":
					close(entered)
					select {
					case <-job.Done():
						close(cancelled)
					case <-ctx.Done():
					}
					return nil, job.Err()
				}
				return nil, errors.New("changed input")
			})
			server, err := Start(Config{Dir: p.Dir(), State: db, PublicReader: reader, DesktopAvailability: true,
				ReaderAvailability: availabilityFunc(func(context.Context) (routing.Availability, error) { return a, nil })})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				stop, finish := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
				defer finish()
				if err := server.Shutdown(stop); err != nil {
					t.Error("shutdown", err)
				}
			}()
			cli, err := Dial(ctx, p.Dir(), "cli")
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()
			q := &v1.PublicReaderRequest{Header: cli.Header("session"), Generation: db.Generation(), Public: true, Uri: uri, Activation: a.Activation[:], TorOffline: offline}
			refuse := func(c *Client, alter func(*v1.PublicReaderRequest)) {
				t.Helper()
				other := proto.Clone(q).(*v1.PublicReaderRequest)
				other.Header = c.Header("")
				alter(other)
				bounded, end := context.WithTimeout(ctx, 2*time.Second)
				defer end()
				stream, err := c.ServePublicReader(bounded, other)
				if err == nil {
					_, err = stream.Recv()
				}
				if err == nil || bounded.Err() != nil || calls.Load() != 0 {
					t.Fatal("reader not refused promptly")
				}
			}
			desktop, err := Dial(ctx, p.Dir(), "desktop")
			if err != nil {
				t.Fatal(err)
			}
			defer desktop.Close()
			refuse(desktop, func(*v1.PublicReaderRequest) {})
			refuse(cli, func(v *v1.PublicReaderRequest) { v.Generation++ })
			refuse(cli, func(v *v1.PublicReaderRequest) { v.Public = false })
			refuse(cli, func(v *v1.PublicReaderRequest) { v.Activation[0] ^= 1 })
			refuse(cli, func(v *v1.PublicReaderRequest) { v.Uri = strings.Split(v.Uri, "@")[0] + "@" + strings.Repeat("cd", 32) })
			// A watchdog still cancels the long stream on test timeout. Only
			// the short case sends an earlier deadline in the RPC itself.
			parent := t.Context()
			if kind == "browser-short" {
				parent = ctx
			}
			session, stop := context.WithCancel(parent)
			defer stop()
			detach := context.AfterFunc(ctx, stop)
			defer detach()
			start := time.Now()
			stream, err := cli.ServePublicReader(session, q)
			if err != nil {
				t.Fatal(err)
			}
			ready, err := stream.Recv()
			if err != nil || checkPublicReader(q, ready) != nil {
				t.Fatal("listener unavailable", err)
			}
			otherMode := proto.Clone(q).(*v1.PublicReaderRequest)
			otherMode.TorOffline = !offline
			if checkPublicReader(otherMode, ready) == nil {
				t.Fatal("reader accepted a change of transport")
			}
			if kind == "browser-short" {
				if ready.ExpiresMs > start.Add(16*time.Second).UnixMilli() {
					t.Fatal("browser ignored the caller's shorter deadline")
				}
			} else if ready.ExpiresMs < start.Add(readerLifetime).UnixMilli() {
				t.Fatal("browser session ended early")
			}
			u, err := url.Parse(ready.Url)
			if err != nil {
				t.Fatal("invalid browser link")
			}
			// Never resolve browser origins or consult a system proxy.
			address := net.JoinHostPort("127.0.0.1", u.Port())
			if offline {
				if u.Port() != "" || !strings.HasSuffix(u.Host, ".onion") || ready.LoopbackPort == 0 {
					t.Fatal("missing offline onion mapping")
				}
				address = net.JoinHostPort("127.0.0.1", strconv.Itoa(int(ready.LoopbackPort)))
			}
			transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", address)
			}}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
			post := func(document string, valid bool) (int, string) {
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+u.Host+"/document", strings.NewReader(document))
				if err != nil {
					return 0, ""
				}
				req.Header.Set("Content-Type", "text/plain;charset=utf-8")
				req.Header.Set("Origin", "http://"+u.Host)
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				if valid {
					req.Header.Set("X-Bunker-Session", u.Fragment)
				}
				resp, err := client.Do(req)
				if err != nil {
					return 0, ""
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
				return resp.StatusCode, strings.TrimSpace(string(body))
			}
			if code, _ := post("p002", false); code != http.StatusForbidden || calls.Load() != 0 {
				t.Fatal("unbound query", code)
			}
			if code, body := post("p002", true); code != http.StatusOK || body != `{"reply":"public answer"}` || calls.Load() != 1 {
				t.Fatal("query result", code)
			}
			result := make(chan int, 1)
			go func() { code, _ := post("p003", true); result <- code }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("query never reached reader")
			}
			stop()
			select {
			case <-cancelled:
			case <-ctx.Done():
				t.Fatal("query survived session cancellation")
			}
			if code := <-result; code == http.StatusOK || calls.Load() != 2 {
				t.Fatal("reply after cancellation", code)
			}
			if _, err := stream.Recv(); err == nil {
				t.Fatal("unexpected second announcement")
			}
			for end := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				conn, err := net.DialTimeout("tcp4", address, 100*time.Millisecond)
				if err != nil {
					break
				}
				conn.Close()
				if time.Now().After(end) {
					t.Fatal("listener survived cancellation")
				}
			}
		})
	}
}

func TestPublicReaderExpiredWindow(t *testing.T) {
	f := authSetup(t)
	a := roleSnapshot(false) // internally consistent but already past its cutoff
	c := &control{auth: f.server, halt: make(chan struct{}), cfg: Config{PublicReader: publicReadFunc(nil),
		ReaderAvailability: availabilityFunc(func(context.Context) (routing.Availability, error) { return a, nil })}}
	ctx := context.WithValue(context.WithValue(t.Context(), roleKey{}, "cli"), callerKey{}, "fixture")
	q := &v1.PublicReaderRequest{Header: f.header(), Generation: f.server.generation, Public: true,
		Uri: fmt.Sprintf("bunker://%x/paper-index@%x", [32]byte{3}, a.Release), Activation: a.Activation[:]}
	if _, err := c.readerWindow(ctx, q); err != unavailable {
		t.Fatal("expired availability granted a session", err)
	}
}
