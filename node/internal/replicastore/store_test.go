//go:build (darwin && cgo) || linux

package replicastore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	"go.etcd.io/bbolt"
)

func privateDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("private temporary directory")
	}
	return dir
}

// Local-only CA and three short-lived identities. The production addresses
// are on distinct hosts. All loopback TLS identities here have one IP SAN.
func setup(t *testing.T) []Config {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	peers := map[string]string{}
	var configs []Config
	for i, name := range []string{"a", "b", "c"} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		peers[name] = l.Addr().String()
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i) + 2), KeyUsage: x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter}
		raw, err := x509.CreateCertificate(rand.Reader, leaf, ca, p, key)
		if err != nil {
			t.Fatal(err)
		}
		tc := &tls.Config{RootCAs: roots, ClientCAs: roots, Certificates: []tls.Certificate{{Certificate: [][]byte{raw}, PrivateKey: k}}}
		configs = append(configs, Config{ID: name, Bind: peers[name], Peers: peers, TLS: tc, Dir: privateDir(t), Bootstrap: i == 0})
	}
	return configs
}

func start(t *testing.T, cfg Config) *Store {
	t.Helper()
	s, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal("start", cfg.ID, err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func waitUntil(t *testing.T, ready func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ready() {
			return
		}
	}
	t.Fatal("cluster failed to converge")
}

func elected(t *testing.T, all []*Store) int {
	t.Helper()
	leader := -1
	waitUntil(t, func() bool {
		for i, node := range all {
			if node.group.State() == raft.Leader && node.await(t.Context(), nil) == nil {
				leader = i
				return true
			}
		}
		return false
	})
	return leader
}

func TestQuorumRecovery(t *testing.T) {
	cfg := setup(t)
	ctx := t.Context()
	nodes := make([]*Store, len(cfg))
	for i := range cfg {
		nodes[i] = start(t, cfg[i])
		cfg[i].Bootstrap = false
	}
	a := elected(t, nodes)
	b, c := (a+1)%3, (a+2)%3
	leader := nodes[a]
	if _, err := nodes[b].Get(ctx, "unknown"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("read from follower", err)
	}
	if _, err := leader.Get(ctx, "unknown"); !errors.Is(err, ErrMissing) {
		t.Fatal("missing", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := leader.CAS(canceled, "key", nil, []byte("x")); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled write", err)
	}
	if err := leader.CAS(ctx, "key", nil, []byte{}); err != nil {
		t.Fatal("empty", err)
	}
	if v, err := leader.Get(ctx, "key"); err != nil || v == nil || len(v) != 0 {
		t.Fatal("empty value was lost", err)
	}
	if err := leader.CAS(ctx, "key", nil, []byte("overwrite")); !errors.Is(err, ErrConflict) {
		t.Fatal("absence check", err)
	}
	if err := leader.CAS(ctx, "key", []byte{}, nil); err != nil {
		t.Fatal("delete", err)
	}
	if err := leader.CAS(ctx, "key", nil, make([]byte, MaxValue+1)); !errors.Is(err, ErrLimit) {
		t.Fatal("oversize", err)
	}
	// Only one compare against a given head may succeed.
	result := make(chan error, 8)
	for i := range cap(result) {
		go func() { result <- leader.CAS(ctx, "head", nil, []byte{byte(i)}) }()
	}
	wins := 0
	for range cap(result) {
		switch err := <-result; err {
		case nil:
			wins++
		case ErrConflict:
		default:
			t.Fatal("contested write", err)
		}
	}
	if wins != 1 {
		t.Fatal("committed owners", wins)
	}
	head, err := leader.Get(ctx, "head")
	if err != nil {
		t.Fatal(err)
	}
	if err := leader.CASIf(ctx, "pending", nil, []byte("x"), "head", []byte("stale")); !errors.Is(err, ErrConflict) {
		t.Fatal("stale guard", err)
	}
	if err := leader.CASIf(ctx, "pending", nil, []byte("x"), "head", head); err != nil {
		t.Fatal("guarded write", err)
	}
	if err := leader.CASIf(ctx, "pending", []byte("x"), nil, "missing", head); !errors.Is(err, ErrConflict) {
		t.Fatal("missing guard", err)
	}
	if err := leader.CASIf(ctx, "pending", []byte("x"), nil, "head", head); err != nil {
		t.Fatal("guarded deletion", err)
	}
	data := make([]byte, MaxValue)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	for i := range 16 {
		if err := leader.CAS(ctx, fmt.Sprintf("file/%02d", i), nil, data); err != nil {
			t.Fatal("blob", i, err)
		}
	}
	names, err := leader.List(ctx, "file/")
	if err != nil || len(names) != 16 || !slices.IsSorted(names) {
		t.Fatal("list", len(names), err)
	}
	if got, err := leader.Keys("file/", 3); err != nil || !slices.Equal(got, names[:3]) {
		t.Fatal("local keys", err)
	}
	if _, err := nodes[b].Page(ctx, "file/", ""); !errors.Is(err, ErrUnavailable) {
		t.Fatal("read page from follower", err)
	}
	observed, err := leader.Applied()
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	after := ""
	for {
		page, err := leader.Page(ctx, "file/", after)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		if len(page) > 4 {
			t.Fatal("unbounded page")
		}
		for _, entry := range page {
			if len(seen) >= len(names) || !bytes.Equal(entry.Value, data) {
				t.Fatal("wrong page data")
			}
			seen = append(seen, entry.Key)
			after = entry.Key
		}
	}
	if !slices.Equal(seen, names) {
		t.Fatal("missing keys across pages")
	}
	// Keep two healthy members and compact the leader while the third is
	// offline. The replacement needs both the snapshot and the trailing log.
	if err := nodes[c].Close(); err != nil {
		t.Fatal(err)
	}
	if err := leader.group.Snapshot().Error(); err != nil {
		t.Fatal("snapshot", err)
	}
	if n, err := leader.disk.FirstIndex(); err != nil || n < 2 {
		t.Fatal("log not compacted", n, err)
	}
	// The page barriers and snapshot must not change the command index.
	// Two agents competing for one remaining slot cannot both pass.
	for _, name := range []string{"catalog/a", "catalog/b"} {
		go func() { result <- leader.CASAt(ctx, name, []byte("new"), observed) }()
	}
	inserted := 0
	for range 2 {
		switch err := <-result; err {
		case nil:
			inserted++
		case ErrConflict:
		default:
			t.Fatal("indexed creation", err)
		}
	}
	if inserted != 1 {
		t.Fatal("indexed creation count", inserted)
	}
	winner, err := leader.List(ctx, "catalog/")
	if err != nil || len(winner) != 1 {
		t.Fatal("wrong committed count", err)
	}
	current, err := leader.Applied()
	if err != nil {
		t.Fatal(err)
	}
	if err := leader.CASAt(ctx, winner[0], []byte("overwrite"), current); !errors.Is(err, ErrConflict) {
		t.Fatal("insert replaced existing key", err)
	}
	if err := leader.CASIf(ctx, "after", nil, []byte("latest"), "head", head); err != nil {
		t.Fatal(err)
	}
	_, index, err := leader.LocalStats()
	if err != nil {
		t.Fatal(err)
	}
	cfg[c].Dir = privateDir(t)
	nodes[c] = start(t, cfg[c])
	waitUntil(t, func() bool {
		n, applied, err := nodes[c].LocalStats()
		return err == nil && n == 19 && applied == index
	})
	// Demote the old leader. The two remaining voters retain all values.
	if err := leader.Close(); err != nil {
		t.Fatal(err)
	}
	check := func(s *Store) {
		t.Helper()
		if got, err := s.Get(ctx, winner[0]); err != nil || string(got) != "new" {
			t.Fatal("indexed insert replay", err)
		}
		for _, k := range names {
			if got, err := s.Get(ctx, k); err != nil || !bytes.Equal(got, data) {
				t.Fatal("lost file", k, err)
			}
		}
		if got, err := s.Get(ctx, "after"); err != nil || string(got) != "latest" {
			t.Fatal("lost suffix", err)
		}
	}
	i := elected(t, nodes)
	check(nodes[i])
	other := c
	if i == c {
		other = b
	}
	if err := nodes[other].Close(); err != nil {
		t.Fatal(err)
	}
	if err := nodes[i].CAS(ctx, "head", []byte("stale"), []byte("x")); !errors.Is(err, ErrUnavailable) {
		t.Fatal("minority write", err)
	}
	if _, err := nodes[i].Get(ctx, "after"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("minority read", err)
	}
	if err := nodes[i].Close(); err != nil {
		t.Fatal(err)
	}
	// Reopen every durable directory. None may silently form a new cluster.
	for i := range cfg {
		nodes[i] = start(t, cfg[i])
	}
	check(nodes[elected(t, nodes)])
}

func TestPrivateMember(t *testing.T) {
	cfg := setup(t)
	ctx := t.Context()
	unverified := cfg[0]
	unverified.TLS = cfg[0].TLS.Clone()
	unverified.TLS.InsecureSkipVerify = true
	if _, err := Open(ctx, unverified); !errors.Is(err, ErrConfig) {
		t.Fatal("unverified client", err)
	}
	other := setup(t)
	if err := os.Symlink(filepath.Join(cfg[2].Dir, "absent"), filepath.Join(other[0].Dir, "view.db")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, other[0]); !errors.Is(err, ErrConfig) {
		t.Fatal("view symlink", err)
	}
	s := start(t, cfg[0])
	wrong := cfg[1]
	wrong.Dir = cfg[0].Dir
	if _, err := Open(ctx, wrong); err == nil {
		t.Fatal("reused a locked directory")
	}
	// Unknown identities cannot exchange records on the Raft listener.
	client := cfg[1].TLS.Clone()
	client.Certificates = other[1].TLS.Certificates
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", cfg[0].Bind, client)
	if err == nil {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err = c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("foreign member not rejected", err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, wrong); !errors.Is(err, ErrConfig) {
		t.Fatal("changed member", err)
	}
	mismatched := cfg[0]
	mismatched.Scope[0] = 1
	if _, err := Open(ctx, mismatched); !errors.Is(err, ErrConfig) {
		t.Fatal("changed group scope", err)
	}
}

func TestCorruptSnapshot(t *testing.T) {
	m, err := newMachine(privateDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer m.db.Close()
	data := encode("x", nil, []byte("value"))
	if err := m.Apply(&raft.Log{Data: data, Index: 5}); err != nil {
		t.Fatal(err)
	}
	snap, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err = snap.(*snapshot).write(&buf)
	snap.Release()
	if err != nil {
		t.Fatal(err)
	}
	buf.Truncate(buf.Len() - 1)
	if err := m.Restore(io.NopCloser(&buf)); err == nil {
		t.Fatal("accepted truncated data")
	}
	if _, err := m.get("x"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("served partial restore", err)
	}
}

func TestRefuseUnrecognizedState(t *testing.T) {
	for _, name := range []string{"view.db", "raft.db", "snapshots/permTest"} {
		t.Run(name, func(t *testing.T) {
			cfg := setup(t)[0]
			path := filepath.Join(cfg.Dir, name)
			if name == "raft.db" {
				// A valid Bolt file is not proof of membership. Even opening
				// it as a new Raft store could mutate the original buckets.
				db, err := bbolt.Open(path, 0600, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := start(t, cfg).Close(); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("unrelated contents"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if s, err := Open(t.Context(), cfg); !errors.Is(err, ErrConfig) {
				if s != nil {
					_ = s.Close()
				}
				t.Fatal("accepted unrecognized state", err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("modified an unrelated file", err)
			}
		})
	}
}

func TestShutdownInterruptsSnapshot(t *testing.T) {
	cfg := setup(t)
	cfg[0].Bootstrap = false
	s := start(t, cfg[0])
	peer, err := listen(t.Context(), cfg[1])
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if err := peer.Listener.(*net.TCPListener).SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		body := make([]byte, 2<<20)
		req := &raft.InstallSnapshotRequest{Size: int64(len(body))}
		result <- s.transport.InstallSnapshot(raft.ServerID(cfg[1].ID), raft.ServerAddress(cfg[1].Bind), req, new(raft.InstallSnapshotResponse), bytes.NewReader(body))
	}()
	conn, err := peer.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Complete TLS, then deliberately withhold the snapshot response.
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("unexpected success without a response")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown left an outgoing snapshot alive")
	}
}
