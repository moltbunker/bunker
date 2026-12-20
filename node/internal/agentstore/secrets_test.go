//go:build (darwin && cgo) || linux

package agentstore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/secretstore"
)

const sampleCredential = "test-only-credential\x00\r\n"
const testBinding = "demo-api"
const credentialName = "sample_token"

func secretCertificate(t *testing.T, usage x509.ExtKeyUsage, ip net.IP) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("temporary TLS key")
	}
	t.Cleanup(func() { clear(key) })
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature,
		IPAddresses: []net.IP{ip},
	}
	raw, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal("temporary TLS certificate")
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal("temporary TLS certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: leaf}, roots
}

func secretFixture(t *testing.T, agent digest, d *Device, ip net.IP, handler http.HandlerFunc) connector {
	t.Helper()
	server, roots := secretCertificate(t, x509.ExtKeyUsageServerAuth, ip)
	client, clients := secretCertificate(t, x509.ExtKeyUsageClientAuth, net.IPv4(127, 0, 0, 1))
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, ClientCAs: clients, ClientAuth: tls.RequireAndVerifyClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	d.tls = &tls.Config{Certificates: []tls.Certificate{client}, RootCAs: roots, MinVersion: tls.VersionTLS13}
	c := connector{Agent: Encode(agent), Binding: testBinding, Node: Encode(sha256.Sum256(server.Leaf.RawSubjectPublicKeyInfo)), Address: srv.Listener.Addr().String()}
	d.connectors = []connector{c}
	return c
}

func secretDevice(t *testing.T, owner digest) (*Device, string) {
	t.Helper()
	profile, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(profile, 0700) != nil {
		t.Fatal("private lab directory")
	}
	path := filepath.Join(profile, "sample")
	if os.WriteFile(path, []byte(sampleCredential), 0600) != nil {
		t.Fatal("fixture input")
	}
	// A nil catalog client makes unintentional replication fail the test.
	return &Device{profile: profile, owner: owner, now: time.Now, gate: make(chan struct{}, 1)}, path
}

func TestSecretCommands(t *testing.T) {
	a := testAccess(t)
	d, path := secretDevice(t, a.Owner)
	now := time.Unix(1750000000, 1234)
	d.now = func() time.Time { return now }
	var calls, status atomic.Int32
	status.Store(204)
	conn := secretFixture(t, a.Agent, d, net.IPv4(127, 0, 0, 1), func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		data, err := io.ReadAll(r.Body)
		defer clear(data)
		if err != nil || r.Method != http.MethodPost || r.RequestURI != "/v1/use/"+testBinding ||
			r.Header.Get("Content-Type") != "application/octet-stream" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("Cookie") != "" || r.ContentLength != int64(len(sampleCredential)) ||
			!bytes.Equal(data, []byte(sampleCredential)) || len(r.TLS.VerifiedChains) == 0 {
			t.Error("unexpected connector request")
		}
		if status.Load() != 204 {
			w.Header().Set("Location", "/do-not-follow")
			w.WriteHeader(int(status.Load()))
			_, _ = w.Write(data)
			return
		}
		w.WriteHeader(204)
	})
	run := func(op Operation, want error) Result {
		t.Helper()
		out, err := d.Do(t.Context(), a, op)
		raw, e := json.Marshal(out)
		if !errors.Is(err, want) || e != nil || bytes.Contains(raw, []byte("test-only-credential")) || bytes.Contains(raw, []byte(conn.Address)) {
			t.Fatal("unexpected secret command result", op.Action)
		}
		return out
	}
	set := Operation{Action: "secret-set", Name: credentialName, File: path}
	list := Operation{Action: "secret-list"}
	use := Operation{Action: "secret-use", Name: credentialName, Binding: testBinding, Node: conn.Node}
	grant := use
	grant.Action = "secret-grant"
	grant.Seconds = 2
	run(grant, ErrMissing)
	run(use, ErrDenied)
	run(set, nil)
	run(use, ErrDenied)
	run(grant, nil)
	items := run(list, nil).Secrets
	if len(items) != 1 || items[0] != (SecretInfo{Name: credentialName, Node: conn.Node, Binding: testBinding, Until: now.Unix() + 2, Active: true}) {
		t.Fatal("missing grant metadata")
	}
	run(use, nil)
	if calls.Load() != 1 {
		t.Fatal("wrong send count")
	}
	for _, code := range []int32{200, 302, 307, 503} {
		status.Store(code)
		run(use, ErrDenied)
	}
	if calls.Load() != 5 {
		t.Fatal("retry or redirect")
	}
	status.Store(204)

	old := d.connectors
	d.connectors = nil
	if run(list, nil).Secrets[0].Active {
		t.Fatal("stale connector")
	}
	run(use, ErrDenied)
	run(grant, ErrDenied)
	d.connectors = old
	for _, change := range []func(*connector){
		func(c *connector) { c.Agent = Encode(digest{9}) },
		func(c *connector) { c.Binding = "other" },
		func(c *connector) { c.Node = Encode(digest{9}) },
		func(c *connector) { c.Address = "https://invalid.invalid" },
	} {
		c := conn
		change(&c)
		d.connectors = []connector{c}
		run(grant, ErrDenied)
		run(use, ErrDenied)
	}
	d.connectors = old
	now = now.Add(2 * time.Second)
	run(use, ErrDenied)
	if run(list, nil).Secrets[0].Active {
		t.Fatal("expired grant")
	}
	now = now.Add(-3 * time.Second)
	run(use, ErrDenied)
	if calls.Load() != 5 {
		t.Fatal("unauthorized connector use")
	}
	now = now.Add(4 * time.Second)
	run(grant, nil)
	run(set, nil)
	run(use, ErrDenied)
	run(grant, nil)
	run(Operation{Action: "secret-revoke", Name: credentialName}, nil)
	run(use, ErrDenied)
	if run(list, nil).Secrets[0] != (SecretInfo{Name: credentialName}) {
		t.Fatal("grant still listed")
	}
	run(grant, nil)
	run(Operation{Action: "secret-remove", Name: credentialName}, nil)
	run(use, ErrDenied)
	if len(run(list, nil).Secrets) != 0 || calls.Load() != 5 {
		t.Fatal("removal did not take effect")
	}
}

func TestSecretRun(t *testing.T) {
	a := testAccess(t)
	d, input := secretDevice(t, a.Owner)
	var delivered atomic.Int32
	c := secretFixture(t, a.Agent, d, net.IPv4(127, 0, 0, 1), func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		defer clear(data)
		if err != nil || !bytes.Equal(data, []byte(sampleCredential)) {
			t.Error("unexpected connector body")
		}
		delivered.Add(1)
		w.WriteHeader(204)
	})
	run := func(device *Device, op Operation, want error) {
		t.Helper()
		out, err := device.Do(t.Context(), a, op)
		data, e := json.Marshal(out)
		if err != want || e != nil || string(data) != "{}" {
			t.Fatal("unexpected private invocation result")
		}
	}
	run(d, Operation{Action: "secret-set", Name: credentialName, File: input}, nil)
	grant := Operation{Action: "secret-grant", Name: credentialName, Node: c.Node, Binding: c.Binding, Seconds: 60}
	run(d, grant, nil)
	program := []byte("public fixture for a simulated worker")
	pin := sha256.Sum256(program)
	path := filepath.Join(d.profile, "program")
	if os.WriteFile(path, program, 0600) != nil {
		t.Fatal("program fixture")
	}
	call := Operation{Action: "secret-run", Name: credentialName, Node: c.Node, Binding: c.Binding, File: path, Component: pin}
	run(d, call, ErrDenied)
	var runs int
	var next []byte
	var guestErr error
	var revoke bool
	d.Run = func(_ context.Context, data []byte, expected digest, state []byte, binding string) ([]byte, error) {
		runs++
		if expected != pin || !bytes.Equal(data, program) || state != nil || binding != c.Binding {
			t.Fatal("unexpected guest input")
		}
		if revoke {
			// A second handle can withdraw permission while the guest runs.
			other := &Device{owner: a.Owner, profile: d.profile, now: d.now, gate: make(chan struct{}, 1)}
			run(other, Operation{Action: "secret-revoke", Name: credentialName}, nil)
		}
		return next, guestErr
	}
	wrong := call
	wrong.Component[0] ^= 1
	run(d, wrong, ErrDenied)
	if runs != 0 {
		t.Fatal("executed an unapproved program")
	}
	for _, invalid := range [][]byte{{1}, {}} {
		next = invalid
		run(d, call, ErrDenied)
	}
	next = nil
	guestErr = errors.New(sampleCredential)
	run(d, call, ErrDenied)
	guestErr = nil
	revoke = true
	run(d, call, ErrDenied)
	if delivered.Load() != 0 {
		t.Fatal("a refused proposal reached the connector")
	}
	revoke = false
	run(d, call, ErrDenied)
	if runs != 4 {
		t.Fatal("started a worker after grant revocation")
	}
	run(d, grant, nil)
	wrong = call
	wrong.Name = "ungranted"
	run(d, wrong, ErrDenied)
	wrong = call
	wrong.Node = Encode(digest{7})
	run(d, wrong, ErrDenied)
	run(d, call, nil)
	if runs != 5 || delivered.Load() != 1 {
		t.Fatal("unexpected guest or connector call count")
	}
}

func TestSecretTLSChecks(t *testing.T) {
	for _, test := range []string{"wrong-pin", "unknown-ca", "wrong-ip", "existing-policy"} {
		t.Run(test, func(t *testing.T) {
			a := testAccess(t)
			d, path := secretDevice(t, a.Owner)
			ip := net.IPv4(127, 0, 0, 1)
			if test == "wrong-ip" {
				ip = net.IPv4(127, 0, 0, 2)
			}
			var delivered atomic.Bool
			c := secretFixture(t, a.Agent, d, ip, func(w http.ResponseWriter, r *http.Request) { delivered.Store(true); w.WriteHeader(204) })
			switch test {
			case "wrong-pin":
				c.Node = Encode(digest{33})
				d.connectors = []connector{c}
			case "unknown-ca":
				d.tls.RootCAs = x509.NewCertPool()
			case "existing-policy":
				d.tls.VerifyConnection = func(tls.ConnectionState) error { return errors.New(sampleCredential) }
			}
			for _, op := range []Operation{
				{Action: "secret-set", Name: credentialName, File: path},
				{Action: "secret-grant", Name: credentialName, Node: c.Node, Binding: c.Binding, Seconds: 30},
			} {
				if _, err := d.Do(t.Context(), a, op); err != nil {
					t.Fatal("could not prepare test grant")
				}
			}
			_, err := d.Do(t.Context(), a, Operation{Action: "secret-use", Name: credentialName, Node: c.Node, Binding: c.Binding})
			if err != ErrDenied || delivered.Load() {
				t.Fatal("failed TLS policy must prevent disclosure")
			}
		})
	}
}

func TestSecretCommandValidation(t *testing.T) {
	a := testAccess(t)
	d, path := secretDevice(t, a.Owner)
	peer := Encode(digest{2})
	for _, op := range []Operation{
		{Action: "secret-get", Name: credentialName},
		{Action: "secret-list", Node: peer},
		{Action: "secret-list", Name: "name"},
		{Action: "secret-list", IsFile: true},
		{Action: "secret-set", File: path, Name: "../name"},
		{Action: "secret-set", Name: "name"},
		{Action: "secret-revoke", Name: "name", Revision: 1},
		{Action: "secret-remove", Name: "name", File: path},
		{Action: "secret-grant", Name: "name", Binding: testBinding, Node: peer, Seconds: 0},
		{Action: "secret-grant", Name: "name", Binding: testBinding, Node: peer, Seconds: int64(secretstore.MaxGrant/time.Second) + 1},
		{Action: "secret-grant", Name: "name", Binding: testBinding, Node: peer, Seconds: 1 << 62},
		{Action: "secret-use", Name: "name", Binding: testBinding, Node: peer, Seconds: 1},
		{Action: "secret-use", Name: "name", Binding: "https://invalid.invalid", Node: peer},
		{Action: "secret-use", Name: "name", Binding: testBinding, Node: strings.Repeat("X", 64)},
	} {
		if _, err := d.Do(t.Context(), a, op); err != ErrInvalid {
			t.Fatal("unexpected operation accepted", op.Action)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	set := Operation{Action: "secret-set", File: path, Name: credentialName}
	if _, err := d.Do(ctx, a, set); err != context.Canceled {
		t.Fatal("canceled set")
	}
	a.Local[0] ^= 1
	if _, err := d.Do(t.Context(), a, set); err != ErrDenied {
		t.Fatal("unverified local key")
	}
	a.Local[0] ^= 1
	if os.Chmod(path, 0644) != nil {
		t.Fatal("file mode")
	}
	if _, err := d.Do(t.Context(), a, set); err != ErrInvalid {
		t.Fatal("unsafe file permissions")
	}
	if os.Chmod(path, 0600) != nil || os.Truncate(path, secretstore.MaxValueBytes+1) != nil {
		t.Fatal("file size")
	}
	if _, err := d.Do(t.Context(), a, set); err != ErrInvalid {
		t.Fatal("oversized secret")
	}
}
