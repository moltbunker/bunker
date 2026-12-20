//go:build (darwin && cgo) || linux

package agentstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"time"

	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/replicastore"
	"bunker.local/node/internal/secretstore"
)

// All members in a group serve a single pinned owner. Only a separate,
// dedicated API CA can enrol that owner's clients. API peers are never
// accepted by the consensus listener.
type settings struct {
	Owner      string            `json:"owner"`
	Tier       string            `json:"tier"`
	ID         string            `json:"id,omitempty"`
	Peers      map[string]string `json:"peers,omitempty"`
	Listen     string            `json:"listen,omitempty"`
	Servers    []string          `json:"servers,omitempty"`
	Connectors []connector       `json:"connectors,omitempty"`
}
type connector struct {
	Agent   string `json:"agent"`
	Binding string `json:"binding"`
	Node    string `json:"node"`
	Address string `json:"address"`
}

func privateAddress(s string) bool {
	a, e := netip.ParseAddrPort(s)
	return e == nil && a.String() == s && a.Port() >= 1024 && a.Addr().Zone() == "" && !a.Addr().Is4In6() && (a.Addr().IsPrivate() || a.Addr().IsLoopback())
}

func config(dir string) (settings, digest, error) {
	var cfg settings
	if !privatefs.RuntimeDir(dir) {
		return cfg, digest{}, ErrInvalid
	}
	b, err := readSmall(filepath.Join(dir, "settings.json"), 16<<10)
	if err != nil {
		return cfg, digest{}, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&cfg) != nil || d.Decode(&struct{}{}) != io.EOF || Tier(cfg.Tier) == 0 {
		return cfg, digest{}, ErrInvalid
	}
	owner, err := Decode(cfg.Owner)
	if err != nil || !records.ValidIssuer(owner[:]) {
		return cfg, digest{}, ErrInvalid
	}
	return cfg, owner, nil
}

func transport(dir, p string) (*tls.Config, digest, error) {
	key, err := readSmall(filepath.Join(dir, p+"key.pem"), 32<<10)
	if err != nil {
		return nil, digest{}, ErrInvalid
	}
	defer clear(key)
	pem, err := readSmall(filepath.Join(dir, p+"cert.pem"), 32<<10)
	if err != nil {
		return nil, digest{}, ErrInvalid
	}
	roots, err := readSmall(filepath.Join(dir, p+"ca.pem"), 32<<10)
	if err != nil {
		return nil, digest{}, ErrInvalid
	}
	ca := x509.NewCertPool()
	pair, err := tls.X509KeyPair(pem, key)
	if err != nil || !ca.AppendCertsFromPEM(roots) {
		return nil, digest{}, ErrInvalid
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || cert.IsCA {
		return nil, digest{}, ErrInvalid
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca, ClientCAs: ca, Certificates: []tls.Certificate{pair}, SessionTicketsDisabled: true}, sha256.Sum256(cert.RawSubjectPublicKeyInfo), nil
}

const route = "/v1/catalog"
const maxRPC = records.MaxRecordBytes

func packet(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxRPC+1))
	if err != nil || len(b) > maxRPC {
		return nil, ErrInvalid
	}
	return b, nil
}
func resultCode(err error) int {
	switch {
	case err == nil:
		return 200
	case errors.Is(err, ErrInvalid):
		return 400
	case errors.Is(err, ErrDenied):
		return 403
	case errors.Is(err, ErrMissing):
		return 404
	case errors.Is(err, ErrConflict):
		return 409
	case errors.Is(err, ErrQuota):
		return 413
	default:
		return 503
	}
}

// Serve hosts only opaque blocks and the signed catalog, with no owner
// credentials or agent runtimes on the storage member.
func Serve(ctx context.Context, dir, profile string, bootstrap bool) error {
	return serve(ctx, dir, profile, bootstrap, time.Now)
}

func serve(ctx context.Context, dir, profile string, bootstrap bool, now func() time.Time) error {
	cfg, owner, err := config(dir)
	if err != nil || len(cfg.Servers) != 0 || len(cfg.Connectors) != 0 || !privateAddress(cfg.Listen) || len(cfg.Peers) != 3 {
		return ErrInvalid
	}
	for _, addr := range cfg.Peers {
		if !privateAddress(addr) {
			return ErrInvalid
		}
	}
	tc, _, err := transport(dir, "")
	if err != nil {
		return err
	}
	tc.ClientAuth = tls.RequireAndVerifyClientCert
	raftTLS, _, err := transport(dir, "peer-")
	if err != nil || raftTLS.RootCAs.Equal(tc.RootCAs) {
		return ErrInvalid
	}
	scope := sha256.Sum256([]byte("bunker/private-storage/v1/" + cfg.Owner + "/" + cfg.Tier))
	st, err := replicastore.Open(ctx, replicastore.Config{Scope: scope, ID: cfg.ID, Bind: cfg.Peers[cfg.ID], Peers: cfg.Peers, Dir: profile, TLS: raftTLS, Bootstrap: bootstrap})
	if err != nil {
		return ErrUnavailable
	}
	defer st.Close()
	engine := &service{store: st, owner: owner, quota: Tier(cfg.Tier), now: now, gate: make(chan struct{}, 1)}
	mux := http.NewServeMux()
	slots := make(chan struct{}, 12)
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		count, applied, err := st.LocalStats()
		if err != nil {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": cfg.ID, "keys": count, "applied": applied, "leader": st.Leader()})
	})
	mux.HandleFunc("POST "+route, func(w http.ResponseWriter, r *http.Request) {
		if st.Leader() != cfg.ID {
			w.WriteHeader(503)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(503)
			return
		}
		raw, err := packet(r.Body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		q, err := records.DecodeUnsigned[request](raw)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		op, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		out, err := engine.call(op, sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo), q)
		if err != nil {
			w.WriteHeader(resultCode(err))
			return
		}
		data, err := records.Canonical(out)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/cbor")
		_, _ = w.Write(data)
	})
	ln, err := tls.Listen("tcp", cfg.Listen, tc)
	if err != nil {
		return ErrUnavailable
	}
	server := &http.Server{Handler: mux, MaxHeaderBytes: 4096, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 130 * time.Second, IdleTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			stop, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			if server.Shutdown(stop) != nil {
				_ = server.Close()
			}
			cancel()
			<-done
			return nil
		case <-done:
			return ErrUnavailable
		case <-ticker.C:
			if st.Leader() == cfg.ID {
				attempt, cancel := context.WithTimeout(ctx, 60*time.Second)
				_ = engine.sweep(attempt)
				cancel()
			}
		}
	}
}

type client struct {
	endpoints []string
	last      atomic.Uint32
	http      *http.Client
}

func httpClient(tc *tls.Config) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tc, DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second, IdleConnTimeout: 15 * time.Second, DisableCompression: true, MaxResponseHeaderBytes: 4096, MaxConnsPerHost: 8}, Timeout: 125 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (c *client) call(ctx context.Context, q request) (response, error) {
	var zero response
	body, err := records.Canonical(q)
	if err != nil {
		return zero, ErrInvalid
	}
	start := int(c.last.Load())
	for j := 0; j < len(c.endpoints); j++ {
		i := (start + j) % len(c.endpoints)
		req, err := http.NewRequestWithContext(ctx, "POST", "https://"+c.endpoints[i]+route, bytes.NewReader(body))
		if err != nil {
			return zero, ErrInvalid
		}
		res, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return zero, ctx.Err()
			}
			continue
		}
		buf, e := packet(res.Body)
		res.Body.Close()
		switch res.StatusCode {
		case 503:
			continue
		case 403:
			return zero, ErrDenied
		case 404:
			return zero, ErrMissing
		case 409:
			return zero, ErrConflict
		case 413:
			return zero, ErrQuota
		case 200:
			if e != nil {
				return zero, ErrInvalid
			}
			out, e := records.DecodeUnsigned[response](buf)
			if e != nil {
				return zero, ErrInvalid
			}
			c.last.Store(uint32(i))
			return out, nil
		default:
			return zero, ErrInvalid
		}
	}
	return zero, ErrUnavailable
}

func Open(dir, profile string) (*Device, error) {
	cfg, owner, err := config(dir)
	if err != nil || !privatefs.RuntimeDir(profile) || cfg.Listen != "" || cfg.ID != "" || len(cfg.Peers) > 0 || len(cfg.Servers) != 3 || len(cfg.Connectors) > 64 {
		return nil, ErrInvalid
	}
	seen := map[string]bool{}
	for _, addr := range cfg.Servers {
		if !privateAddress(addr) || seen[addr] {
			return nil, ErrInvalid
		}
		seen[addr] = true
	}
	for _, conn := range cfg.Connectors {
		_, e := Decode(conn.Agent)
		_, ee := Decode(conn.Node)
		id := conn.Agent + "/" + conn.Node + "/" + conn.Binding
		if e != nil || ee != nil || !privateAddress(conn.Address) || !secretstore.ValidName(conn.Binding) || seen[id] {
			return nil, ErrInvalid
		}
		seen[id] = true
	}
	tc, writer, err := transport(dir, "")
	if err != nil {
		return nil, err
	}
	cl := &client{http: httpClient(tc), endpoints: cfg.Servers}
	return &Device{owner: owner, writer: writer, remote: cl, profile: profile, quota: Tier(cfg.Tier), now: time.Now, connectors: cfg.Connectors, tls: tc, gate: make(chan struct{}, 1)}, nil
}
