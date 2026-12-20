//go:build integration && linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"go.etcd.io/bbolt"
)

// These peers exist only on the internal bridge for the storage lab. Even
// the read-only health probe uses a separate, authenticated API client.
func storageLabTLS(t *testing.T) *tls.Config {
	t.Helper()
	storageLab(t)
	cert, err := tls.LoadX509KeyPair("/lab/conf/cert.pem", "/lab/conf/key.pem")
	if err != nil {
		t.Fatal("missing test certificate")
	}
	ca, err := os.ReadFile("/lab/conf/ca.pem")
	pool := x509.NewCertPool()
	if err != nil || !pool.AppendCertsFromPEM(ca) {
		t.Fatal("missing test CA")
	}
	return &tls.Config{RootCAs: pool, ClientCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
}

func storageLabAddr(t *testing.T, address string) string {
	t.Helper()
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().IsPrivate() || addr.Port() < 1024 {
		t.Fatal("expected a private fixture address")
	}
	return addr.String()
}

func TestStorageHealth(t *testing.T) {
	tr := &http.Transport{TLSClientConfig: storageLabTLS(t), DisableKeepAlives: true}
	cl := &http.Client{Transport: tr, Timeout: 1500 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var cfg struct{ Servers []string }
	b, err := os.ReadFile("/lab/conf/settings.json")
	if err != nil || json.Unmarshal(b, &cfg) != nil || len(cfg.Servers) != 3 {
		t.Fatal("expected three storage servers")
	}
	type health struct {
		ID, Leader string
		Keys       int
		Applied    uint64
	}
	var results []health
	for _, addr := range cfg.Servers {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+storageLabAddr(t, addr)+"/v1/health", nil)
		if err != nil {
			t.Fatal("invalid health request")
		}
		res, err := cl.Do(req)
		if err != nil {
			continue
		}
		var status health
		err = json.NewDecoder(io.LimitReader(res.Body, 1024)).Decode(&status)
		res.Body.Close()
		if res.StatusCode == http.StatusOK && err == nil {
			results = append(results, status)
		}
	}
	raw, err := json.Marshal(results)
	if err != nil {
		t.Fatal("cannot encode status")
	}
	fmt.Println("HEALTH", string(raw))
}

// Accept a single authorized request and retain only the count. The client
// sends a synthetic value. The fixture knows only its expected hash.
func TestStorageConnector(t *testing.T) {
	tc := storageLabTLS(t)
	tc.ClientAuth = tls.RequireAndVerifyClientCert
	var config struct{ Listen, Client, Sum string }
	b, err := os.ReadFile("/lab/conf/settings.json")
	if err != nil || json.Unmarshal(b, &config) != nil || len(config.Sum) != 64 || len(config.Client) != 64 {
		t.Fatal("invalid connector fixture")
	}
	ln, err := tls.Listen("tcp", storageLabAddr(t, config.Listen), tc)
	if err != nil {
		t.Fatal("cannot start connector")
	}
	defer ln.Close()
	var calls atomic.Int32
	var bad atomic.Bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		data, err := io.ReadAll(io.LimitReader(r.Body, 1025))
		defer clear(data)
		if calls.Add(1) != 1 || r.Method != "POST" || r.URL.RequestURI() != "/v1/use/search" ||
			r.Header.Get("Content-Type") != "application/octet-stream" || err != nil || len(data) > 1024 ||
			fmt.Sprintf("%x", sha256.Sum256(data)) != config.Sum || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 ||
			fmt.Sprintf("%x", sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)) != config.Client {
			bad.Store(true)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	server := &http.Server{Handler: handler, ReadTimeout: 4 * time.Second, WriteTimeout: 4 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	defer server.Close()
	done := make(chan error, 1)
	go func() { done <- server.Serve(ln) }()
	storageLabWrite(t, "/lab/live", []byte("ok"))
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			t.Fatal("connector exited")
		case <-tick.C:
			if _, err := os.Stat("/lab/finish"); err != nil {
				continue
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if server.Shutdown(ctx) != nil || <-done != http.ErrServerClosed || calls.Load() != 1 || bad.Load() {
				t.Fatal("expected exactly one authorized connector use")
			}
			return
		}
	}
}

// Inspect only the test member's durable files and daemon log. Keep enough
// overlap to detect a marker crossing a read boundary without buffering a DB.
func TestStorageAtRest(t *testing.T) {
	storageLab(t)
	root := "/lab/db"
	if os.Getenv("BUNKER_STORAGE_DEVICE") == "1" {
		root = "/lab/node/secrets"
	}
	var markers []string
	if json.Unmarshal([]byte(os.Getenv("BUNKER_STORAGE_MARKERS")), &markers) != nil || len(markers) < 4 {
		t.Fatal("missing test markers")
	}
	overlap := 0
	for _, marker := range markers {
		if len(marker) < 12 || len(marker) > 256 {
			t.Fatal("invalid test marker")
		}
		overlap = max(overlap, len(marker)-1)
	}
	buf := make([]byte, 256<<10)
	checked := 0
	inspect := func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			t.Fatal("unexpected file type")
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		start := 0
		for {
			n, err := f.Read(buf[start:])
			end := start + n
			for _, marker := range markers {
				if bytes.Contains(buf[:end], []byte(marker)) {
					t.Fatal("plaintext test marker on disk")
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			start = min(overlap, end)
			copy(buf[:start], buf[end-start:end])
		}
		checked++
		return nil
	}
	if filepath.WalkDir(root, inspect) != nil || checked == 0 || filepath.WalkDir("/lab/daemon.log", inspect) != nil {
		t.Fatal("storage file scan failed")
	}
	if root != "/lab/db" {
		return
	}
	db, err := bbolt.Open("/lab/db/view.db", 0600, &bbolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		t.Fatal("offline database unavailable")
	}
	defer db.Close()
	digest := sha256.New()
	err = db.View(func(tx *bbolt.Tx) error {
		values := tx.Bucket([]byte("values"))
		if values == nil {
			return fs.ErrInvalid
		}
		return values.ForEach(func(k, v []byte) error {
			digest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(k))))
			digest.Write(k)
			digest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(v))))
			digest.Write(v)
			return nil
		})
	})
	if err != nil {
		t.Fatal("offline replica scan failed")
	}
	fmt.Printf("REPLICA %x\n", digest.Sum(nil))
}
