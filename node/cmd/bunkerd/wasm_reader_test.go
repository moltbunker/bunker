package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/wasmapp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type readerFixture struct {
	dir            string
	public         [32]byte
	release        wasmapp.Release
	prepare, query *v1.WasmReaderRequest
	claims         [3][]byte
}

func makeReader(t *testing.T, dir string, key *peer.Identity, clean bool) {
	t.Helper()
	db, err := storage.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.BindPeer(t.Context(), key.Public()); err != nil {
		t.Fatal(err)
	}
	if clean {
		if err := db.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func signedReader(t *testing.T) *readerFixture {
	t.Helper()
	f := new(readerFixture)
	var keys [5]*peer.Identity
	for i := range keys {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil || os.Chmod(dir, 0700) != nil {
			t.Fatal("temporary peer directory")
		}
		id, err := peer.LoadOrCreate(dir)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = id
		t.Cleanup(func() { _ = id.Close() })
		if i == 4 {
			f.dir, f.public = dir, [32]byte(id.Public())
			makeReader(t, dir, id, true)
		}
	}
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r := wasmapp.Release{Domain: "bunker/wasm-release", Version: 2, Network: "wasm", Owner: [32]byte(public), Agent: [32]byte{1}, Generation: 1,
		Component: [32]byte{9}, Size: 80, Receipt: [32]byte{2}, Chunks: [][32]byte{{9}},
		Routes: []string{"upper"}, Probe: []byte{}, Expected: sha256.Sum256(nil),
		Endpoints: [3]string{"/ip4/127.0.0.1/tcp/11000", "/ip4/127.0.0.1/tcp/11001", "/ip4/127.0.0.1/tcp/11002"},
		Spares:    []wasmapp.Spare{{Slot: 1, Key: [32]byte(keys[3].Public()), Endpoint: "/ip4/127.0.0.1/tcp/11003"}},
		Issued:    now.Unix() - 10, Expires: now.Unix() + 600}
	for i := range r.Providers {
		r.Providers[i] = [32]byte(keys[i].Public())
	}
	f.release = r
	body, err := r.Payload(now)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(body)
	signed, err := records.Seal(key, body)
	if err != nil {
		t.Fatal(err)
	}
	for i := range r.Providers {
		f.claims[i], err = keys[i].SignWasmReady(pin, r.Component, r.Size, now.Unix(), r.Expires)
		if err != nil {
			t.Fatal(err)
		}
	}
	f.prepare = &v1.WasmReaderRequest{Header: &v1.Header{Major: rpc.Major, Profile: "reader", RequestId: "request"}, Action: "prepare",
		Public: true, Owner: r.Owner[:], Release: pin[:], SignedRelease: signed}
	activation, err := r.Activation(now)
	if err != nil {
		t.Fatal(err)
	}
	act := sha256.Sum256(activation)
	f.query = proto.Clone(f.prepare).(*v1.WasmReaderRequest)
	f.query.Action, f.query.Activation, f.query.Route, f.query.Input = "query", act[:], "upper", []byte("hello")
	f.query.SignedActivation, err = records.Seal(key, activation)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// No listener or dial. Keep the approved contact order visible to the test.
type fixtureTransport struct {
	*readerFixture
	opened, closed int
	cfg            p2p.Config
	calls          [][32]byte
}

func (h *fixtureTransport) start(_ context.Context, id *peer.Identity, cfg p2p.Config) (readerTransport, error) {
	if [32]byte(id.Public()) != h.public {
		return nil, errors.New("another reader")
	}
	h.opened++
	h.cfg = cfg
	return h, nil
}
func (h *fixtureTransport) FetchWasmReady(_ context.Context, to p2p.Contact, pin [32]byte) ([]byte, error) {
	h.calls = append(h.calls, [32]byte(to.PublicKey))
	for i, k := range h.release.Providers {
		if [32]byte(to.PublicKey) == k && pin == [32]byte(h.prepare.Release) && slices.Equal(to.Addrs, []string{h.release.Endpoints[i]}) {
			return h.claims[i], nil
		}
	}
	return nil, errors.New("unknown provider")
}
func (h *fixtureTransport) QueryWasm(_ context.Context, to p2p.Contact, q p2p.WasmRequest) ([]byte, error) {
	h.calls = append(h.calls, [32]byte(to.PublicKey))
	spare := h.release.Spares[0]
	if [32]byte(to.PublicKey) != spare.Key || !slices.Equal(to.Addrs, []string{spare.Endpoint}) || q.Route != "upper" ||
		!bytes.Equal(q.Approval, h.query.SignedActivation) || !bytes.Equal(q.Input, h.query.Input) {
		return nil, errors.New("not available")
	}
	return []byte("HELLO"), nil
}
func (h *fixtureTransport) Close() error { h.closed++; return nil }

type readerReady chan string

func (ch readerReady) Write(p []byte) (int, error) {
	ch <- strings.TrimSpace(string(p))
	return len(p), nil
}

func TestWasmReaderSession(t *testing.T) {
	f := signedReader(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for _, request := range []*v1.WasmReaderRequest{f.prepare, f.query} {
		host := &fixtureTransport{readerFixture: f}
		ready, done := make(readerReady, 1), make(chan error, 1)
		go func() { done <- serveReaderControl(ctx, f.dir, ready, host.start) }()
		var dir string
		select {
		case dir = <-ready:
		case err := <-done:
			t.Fatal("reader not ready", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if dir == f.dir || !strings.HasPrefix(filepath.Base(dir), "bunker-reader-") {
			t.Fatal("not an isolated endpoint")
		}
		if p, err := profile.OpenExisting(f.dir); !errors.Is(err, profile.ErrLocked) {
			if p != nil {
				p.Close()
			}
			t.Fatal("reader must remain locked")
		}
		client, err := api.Dial(ctx, dir, "cli")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.GetStatus(ctx, &v1.StatusRequest{Header: client.Header("")}); err == nil {
			t.Fatal("reader exposed regular status")
		}
		q := proto.Clone(request).(*v1.WasmReaderRequest)
		q.Header = client.Header("")
		got, err := client.ReadWasm(ctx, q)
		client.Close()
		if err != nil {
			t.Fatal("authenticated reader", err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("one-shot daemon did not finish")
		}
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Fatal("temporary control profile leaked")
		}
		if host.opened != 1 || host.closed != 1 || !host.cfg.OutboundOnly || !host.cfg.Enabled || host.cfg.Network != "wasm" {
			t.Fatal("reader transport lifecycle")
		}
		if q.Action == "prepare" {
			if len(host.cfg.Invited) != 3 || !slices.Equal(host.calls, f.release.Providers[:]) || !bytes.Equal(got.Activation, f.query.Activation) || len(got.Evidence) == 0 {
				t.Fatal("missing verified readiness")
			}
		} else {
			if len(host.cfg.Invited) != 4 || !slices.Equal(host.calls, [][32]byte{f.release.Providers[0], f.release.Spares[0].Key}) || got.Slot != 1 ||
				[32]byte(got.Provider) != f.release.Spares[0].Key || string(got.Reply) != "HELLO" {
				t.Fatal("wrong fallback or reply")
			}
		}
	}
	p, err := profile.OpenExisting(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := storage.CheckStoppedPeer(ctx, f.dir, f.public); err != nil {
		t.Fatal("not a clean stopped peer", err)
	}
	db, err := storage.OpenExisting(ctx, f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if db.Generation() != 2 || db.Recovered() {
		t.Fatal("a reader request booted the target profile")
	}
}

func TestWasmReaderRefusals(t *testing.T) {
	f := signedReader(t)
	h := &fixtureTransport{readerFixture: f}
	ctx := t.Context()
	p, err := profile.OpenExisting(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := serveReaderControl(ctx, f.dir, io.Discard, h.start); err == nil {
		t.Fatal("opened a busy profile")
	}
	for _, bad := range []func(*v1.WasmReaderRequest){
		func(q *v1.WasmReaderRequest) { q.Public = false },
		func(q *v1.WasmReaderRequest) { q.Release[0] ^= 1 },
		func(q *v1.WasmReaderRequest) { q.SignedRelease[0] ^= 1 },
		func(q *v1.WasmReaderRequest) { q.SignedActivation[0] ^= 1 },
		func(q *v1.WasmReaderRequest) { q.Activation[0] ^= 1 },
		func(q *v1.WasmReaderRequest) { q.Action = "prepare" },
		func(q *v1.WasmReaderRequest) { q.Route = "other" },
		func(q *v1.WasmReaderRequest) { q.MeetingPoints = []byte("untrusted") },
		func(q *v1.WasmReaderRequest) {
			q.Network = true
			q.MeetingIssuer = q.Owner
			q.MeetingPoints = []byte("untrusted")
		},
		func(q *v1.WasmReaderRequest) { q.Slot = 4 },
	} {
		q := proto.Clone(f.query).(*v1.WasmReaderRequest)
		bad(q)
		if got, err := readWasmAsPeer(ctx, f.dir, q, h.start); got != nil || err == nil {
			t.Fatal("accepted invalid request")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := readWasmAsPeer(cancelled, f.dir, f.query, h.start); status.Code(err) != codes.Canceled {
		t.Fatal("ignored cancellation")
	}
	if h.opened != 0 {
		t.Fatal("opened transport on refusal")
	}
	q := proto.Clone(f.query).(*v1.WasmReaderRequest)
	q.Slot = 2
	if _, err := readWasmAsPeer(ctx, f.dir, q, h.start); status.Code(err) != codes.NotFound || !slices.Equal(h.calls, [][32]byte{f.release.Providers[1]}) {
		t.Fatal("ignored slot selection")
	}
	db, err := storage.OpenExisting(ctx, f.dir)
	if err != nil || db.Close() != nil {
		t.Fatal("mark dirty")
	}
	if _, err := readWasmAsPeer(ctx, f.dir, f.query, h.start); err == nil || h.opened != 1 {
		t.Fatal("accepted an unclean reader")
	}
}
