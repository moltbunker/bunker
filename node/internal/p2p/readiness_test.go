//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/records"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// Transport fixture only. Real signed offer, proposal, acceptance and
// candidate. The fixed answer here makes no claim about worker execution.
type readyFixture struct {
	id      *peer.Identity
	ad      *provider.Advertiser
	slot    peer.LeaseSlot
	receipt []byte
	calls   atomic.Int32
	before  func(context.Context) error
}

func (f *readyFixture) MatchesReadiness(network string, id *peer.Identity) bool {
	return f != nil && network == f.slot.Network && id == f.id
}

func (f *readyFixture) ProbeReady(ctx context.Context, requester []byte, p peer.Probe) ([]byte, error) {
	f.calls.Add(1)
	if !bytes.Equal(requester, f.slot.Requester[:]) || p.Slot != f.slot || p.Receipt != sha256.Sum256(f.receipt) {
		return nil, ErrDenied
	}
	if f.before != nil {
		if err := f.before(ctx); err != nil {
			return nil, err
		}
	}
	return f.id.SignReadiness(p, []byte("p002\np003"), time.Now())
}

func readinessFixture(t *testing.T, author, id *peer.Identity) *readyFixture {
	t.Helper()
	return stageFixture(t, author, id, 1)
}

func stageFixture(t *testing.T, author, id *peer.Identity, number uint32) *readyFixture {
	t.Helper()
	mode := provider.ProviderOnly
	if author == id {
		mode = provider.Hybrid
	}
	var ready atomic.Bool
	ready.Store(true)
	ad := offerFixture(t, id, mode, &ready)
	offer, err := ad.Issue(t.Context(), author.Public(), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	o := offer.Offer
	slot := peer.LeaseSlot{
		Network: o.Network, Provider: o.Provider, Requester: o.Requester, Agent: [32]byte{7}, Release: [32]byte{8},
		Deployment: "dep-0123456789abcdef0123456789abcdef", Job: "job-1", ID: "slot-1", Slot: number, Generation: 1,
		StartsMS: o.IssuedMS - 10_000, EndsMS: o.IssuedMS + 60_000, Limits: o.Terms.Limits,
		WorkerMemoryBytes: o.Terms.WorkerMemoryBytes, StorageBytes: 4 << 20, TrafficBytesPerSecond: 1 << 20,
		Privacy: "public", Cancellation: peer.ReleaseRule,
	}
	proposal, err := author.ProposeLease(slot, offer.Envelope, o.Nonce, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := id.AcceptLease(slot, proposal, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.VerifyLease(slot, proposal, receipt, time.Now()); err != nil {
		t.Fatal(err)
	}
	return &readyFixture{id: id, ad: ad, slot: slot, receipt: receipt}
}

func (f *readyFixture) listen(t *testing.T, listen ...string) *Host {
	t.Helper()
	cfg := Config{Enabled: true, Network: f.slot.Network, Listen: listen, Advertiser: f.ad, Readiness: f}
	if f.slot.Provider != f.slot.Requester {
		cfg.Invited = []ed25519.PublicKey{f.slot.Requester[:]}
	}
	h, err := Start(t.Context(), f.id, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	return h
}

func TestReadinessLiveAndHybrid(t *testing.T) {
	for name, listeners := range map[string][]string{"tcp": {tcpAddr}, "quic": {quicAddr}, "hybrid": {tcpAddr, quicAddr}} {
		t.Run(name, func(t *testing.T) {
			a := identity(t)
			b := a
			if name != "hybrid" {
				b = identity(t)
			}
			f := readinessFixture(t, a, b)
			server := f.listen(t, listeners...)
			client := server
			if a != b {
				client = start(t, a, f.slot.Network, b, listeners...)
			}
			remote := server.Contact()
			encoded, err := records.Canonical([]any{"offers", []byte(b.Public()), remote.Addrs})
			if err != nil {
				t.Fatal(err)
			}
			slices.Reverse(remote.Addrs)
			if server.readinessProtocol() != "/bunker/offers/paper-readiness/1.0.0" {
				t.Fatal("protocol changed")
			}
			var prior []byte
			var challenge [32]byte
			for range 2 {
				p, raw, err := client.ProbeReadiness(t.Context(), remote, f.slot, f.receipt)
				if err != nil || p.Slot != f.slot || p.Endpoint != sha256.Sum256(encoded) || p.Receipt != sha256.Sum256(f.receipt) || p.Challenge == challenge {
					t.Fatal("invalid binding", err)
				}
				if got, err := peer.VerifyReadiness(p, raw, time.Now()); err != nil || string(got) != "p002\np003" {
					t.Fatal("bad answer", err)
				}
				if _, err := peer.VerifyReadiness(p, prior, time.Now()); err == nil {
					t.Fatal("replayed response")
				}
				prior, challenge = raw, p.Challenge
			}
			if a == b && server.Stats().Connections != 0 {
				t.Fatal("hybrid dialed itself")
			}
			if f.calls.Load() != 2 {
				t.Fatal("missing evaluations")
			}
			deny := func(c Contact, slot peer.LeaseSlot, receipt []byte) {
				t.Helper()
				p, raw, err := client.ProbeReadiness(t.Context(), c, slot, receipt)
				if err == nil || p != (peer.Probe{}) || raw != nil {
					t.Fatal("failed probe returned evidence")
				}
			}
			unknown := identity(t).Public()
			wrong := f.slot
			wrong.Requester = [32]byte(unknown)
			deny(remote, wrong, f.receipt)
			wrong = f.slot
			wrong.Network = "another"
			deny(remote, wrong, f.receipt)
			deny(Contact{PublicKey: unknown, Addrs: remote.Addrs}, f.slot, f.receipt)
			deny(remote, f.slot, nil)
			deny(remote, f.slot, make([]byte, peer.MaxReceiptBytes+1))
			if len(remote.Addrs) > 1 {
				deny(Contact{PublicKey: remote.PublicKey, Addrs: remote.Addrs[:1]}, f.slot, f.receipt)
			}
			if f.calls.Load() != 2 {
				t.Fatal("invalid probe reached service")
			}
			// Full slot and authenticated receipt checks belong to the service.
			wrong = f.slot
			wrong.Generation++
			deny(remote, wrong, f.receipt)
			deny(remote, f.slot, []byte{1})
			if f.calls.Load() != 4 {
				t.Fatal("service checks not exercised")
			}
		})
	}
}

func TestReadinessConfigAndDisabled(t *testing.T) {
	a, b := identity(t), identity(t)
	f := readinessFixture(t, a, b)
	for _, change := range []func(*Config){
		func(c *Config) { c.Enabled = false },
		func(c *Config) { c.Readiness = &readyFixture{id: a, slot: f.slot} },
		func(c *Config) { bad := f.slot; bad.Network = "other"; c.Readiness = &readyFixture{id: b, slot: bad} },
		func(c *Config) { c.Advertiser = nil },
		func(c *Config) { c.Listen = nil; c.OutboundOnly = true },
	} {
		cfg := Config{Enabled: true, Network: "offers", Listen: []string{tcpAddr}, Readiness: f, Advertiser: f.ad}
		change(&cfg)
		if h, err := Start(t.Context(), b, cfg); !errors.Is(err, ErrConfig) {
			if h != nil {
				_ = h.Close()
			}
			t.Fatal("unbound service", err)
		}
	}
	client := start(t, a, "offers", b, tcpAddr)
	server := start(t, b, "offers", a, tcpAddr)
	if slices.Contains(server.transport.Mux().Protocols(), server.readinessProtocol()) {
		t.Fatal("unexpected service")
	}
	if _, _, err := client.ProbeReadiness(t.Context(), server.Contact(), f.slot, f.receipt); err == nil {
		t.Fatal("disabled provider")
	}
	if _, _, err := (&Host{}).ProbeReadiness(t.Context(), server.Contact(), f.slot, f.receipt); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
}

func TestReadinessRequestBindingAndRestart(t *testing.T) {
	a, b := identity(t), identity(t)
	f := readinessFixture(t, a, b)
	server := f.listen(t, tcpAddr)
	client := start(t, a, "offers", b, tcpAddr)
	contact := server.Contact()
	endpoint, err := ReadinessEndpoint("offers", contact)
	if err != nil {
		t.Fatal(err)
	}
	var original []byte
	var oldServer [32]byte
	other := [32]byte(identity(t).Public())
	exchange := func(kind string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), probeTimeout)
		defer cancel()
		s, stop, err := client.openStream(ctx, contact, client.readinessProtocol())
		if err != nil {
			t.Fatal(kind, err)
		}
		defer stop()
		defer s.Close()
		var serverNonce [32]byte
		if _, err := io.ReadFull(s, serverNonce[:]); err != nil || serverNonce == oldServer {
			t.Fatal("nonce reuse", err)
		}
		req, err := readinessProbe.request(peer.Probe{Slot: f.slot, Endpoint: endpoint, Receipt: sha256.Sum256(f.receipt)}, serverNonce)
		if err != nil {
			t.Fatal(err)
		}
		switch kind {
		case "server":
			req.Server[0] ^= 1
		case "client":
			req.Client = [32]byte{}
			req.Probe.Challenge = readinessProbe.challenge(serverNonce, req.Client)
		case "reflection":
			req.Client = serverNonce
			req.Probe.Challenge = readinessProbe.challenge(serverNonce, serverNonce)
		case "challenge":
			req.Probe.Challenge[0] ^= 1
		case "requester":
			req.Probe.Slot.Requester = other
		case "provider":
			req.Probe.Slot.Provider = other
		case "network":
			req.Probe.Slot.Network = "other"
		case "endpoint":
			req.Probe.Endpoint[0] ^= 1
		case "stale":
			req.Probe.IssuedMS -= 4000
		case "future":
			req.Probe.IssuedMS += 4000
		case "receipt":
			req.Probe.Receipt = [32]byte{}
		}
		raw, err := records.Canonical(req)
		if err != nil {
			t.Fatal(err)
		}
		switch kind {
		case "original":
			original = bytes.Clone(raw)
			oldServer = serverNonce
		case "replay":
			raw = original
		case "trailing":
			raw = append(raw, 0)
		case "truncated":
			raw = raw[:len(raw)-1]
		case "oversized":
			raw = make([]byte, maxStageRequest+1)
		case "noncanonical":
			raw = append([]byte{0xb8, 3}, raw[1:]...)
		case "extra":
			raw[0] = 0xa4
			raw = append(raw, 4, 0)
		case "duplicate":
			raw[0] = 0xa4
			raw = append(raw, 1, 0)
		}
		if put(s, raw) != nil || s.CloseWrite() != nil {
			t.Fatal("write", kind)
		}
		answer, err := io.ReadAll(io.LimitReader(s, peer.MaxReadinessBytes+1))
		if kind == "original" {
			if err != nil {
				t.Fatal(err)
			}
			if _, err := peer.VerifyReadiness(req.Probe, answer, time.Now()); err != nil {
				t.Fatal(err)
			}
		} else if err == nil || len(answer) > 0 {
			t.Fatal("accepted malformed request", kind)
		}
	}
	for _, kind := range []string{"original", "replay", "server", "client", "reflection", "challenge", "requester", "provider", "network", "endpoint", "stale", "future", "receipt", "trailing", "truncated", "oversized", "noncanonical", "extra", "duplicate"} {
		exchange(kind)
	}
	if err := client.Disconnect(contact.PublicKey); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	server = f.listen(t, contact.Addrs...)
	if !slices.Equal(contact.Addrs, server.Contact().Addrs) {
		t.Fatal("listener changed")
	}
	exchange("replay")
	if f.calls.Load() != 1 {
		t.Fatal("bad frames reached the service", f.calls.Load())
	}
}

func TestReadinessRejectsRogueReplies(t *testing.T) {
	a, b := identity(t), identity(t)
	f := readinessFixture(t, a, b)
	client := start(t, a, f.slot.Network, b, tcpAddr)
	rogue := start(t, b, f.slot.Network, a, tcpAddr)
	var calls atomic.Int32
	type captured struct {
		challenge [32]byte
		raw       []byte
	}
	first := make(chan captured, 1)
	rogue.transport.Mux().AddHandler(rogue.readinessProtocol(), func(_ protocol.ID, rw io.ReadWriteCloser) error {
		n := calls.Add(1)
		nonce := [32]byte{4} // deliberately reused by a dishonest provider
		if n == 7 {
			nonce = [32]byte{}
		}
		if err := put(rw, nonce[:]); err != nil || n == 7 {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(rw, maxStageRequest+1))
		var req stageRequest
		if err != nil || stageDecoder.Unmarshal(raw, &req) != nil || req.Server != nonce {
			return ErrDenied
		}
		if n == 5 {
			req.Probe.Slot.Generation++
		}
		candidate, err := b.SignReadiness(req.Probe, []byte("p002\np003"), time.Now())
		if err != nil {
			return err
		}
		switch n {
		case 1:
			first <- captured{req.Probe.Challenge, candidate}
		case 2:
			old := <-first
			if old.challenge == req.Probe.Challenge {
				t.Error("client challenge replay")
			}
			candidate = old.raw
		case 3:
			candidate[len(candidate)-1] ^= 1
		case 4:
			candidate = make([]byte, peer.MaxReadinessBytes+1)
		case 6:
			candidate = append(candidate, 0)
		}
		return put(rw, candidate)
	})
	for i := 1; i <= 7; i++ {
		p, raw, err := client.ProbeReadiness(t.Context(), rogue.Contact(), f.slot, f.receipt)
		if i == 1 {
			if err != nil || len(raw) == 0 {
				t.Fatal("control", err)
			}
		} else if err == nil || p != (peer.Probe{}) || raw != nil {
			t.Fatal("invalid reply produced evidence", i)
		}
	}
	if calls.Load() != 7 {
		t.Fatal("rogue handlers not exercised")
	}
}

func TestReadinessDeadlines(t *testing.T) {
	began := time.Now()
	for _, span := range []time.Duration{time.Second, time.Minute} {
		expiry := began.Add(span).UnixMilli()
		ctx, cancel := stageContext(t.Context(), began, expiry)
		deadline, ok := ctx.Deadline()
		cancel()
		if !ok || deadline.UnixMilli() != min(expiry, began.Add(10*time.Second).UnixMilli()) {
			t.Fatal("incorrect probe deadline")
		}
	}
	a, b := identity(t), identity(t)
	f := readinessFixture(t, a, b)
	f.before = func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > stageTimeout || time.Until(deadline) < 8*time.Second {
			return ErrDenied
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(probeTimeout + 200*time.Millisecond):
			return nil
		}
	}
	server := f.listen(t, tcpAddr)
	client := start(t, a, f.slot.Network, b, tcpAddr)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	s, stop, err := client.openStream(ctx, server.Contact(), client.readinessProtocol())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	defer s.Close()
	var nonce [32]byte
	if _, err := io.ReadFull(s, nonce[:]); err != nil {
		t.Fatal(err)
	}
	// Never send the input frame on one stream. A slow valid probe on
	// another stream gets the separate worker budget after its request FIN.
	if _, _, err := client.ProbeReadiness(t.Context(), server.Contact(), f.slot, f.receipt); err != nil {
		t.Fatal(err)
	}
	var tail [1]byte
	if n, err := s.Read(tail[:]); err == nil || n != 0 || ctx.Err() != nil || f.calls.Load() != 1 {
		t.Fatal("input deadline failed", err)
	}
}

func TestReadinessCancellationAndShutdown(t *testing.T) {
	a, b := identity(t), identity(t)
	f := readinessFixture(t, a, b)
	entered, done := make(chan struct{}), make(chan struct{})
	f.before = func(ctx context.Context) error {
		close(entered)
		<-ctx.Done()
		close(done)
		return ctx.Err()
	}
	server := f.listen(t, quicAddr)
	client := start(t, a, f.slot.Network, b, quicAddr)
	request := func(ctx context.Context) error {
		p, raw, err := client.ProbeReadiness(ctx, server.Contact(), f.slot, f.receipt)
		if p != (peer.Probe{}) || raw != nil {
			return errors.New("evidence after cancellation")
		}
		return err
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := request(ctx); !errors.Is(err, context.Canceled) || client.Stats().Connections > 0 {
		t.Fatal("canceled caller dialed", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- request(ctx) }()
	select {
	case <-entered:
	case <-time.After(probeTimeout):
		t.Fatal("service not called")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) || len(client.calls) != 0 {
			t.Fatal("client cleanup", err)
		}
	case <-time.After(time.Second):
		t.Fatal("caller cancellation ignored")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("host shutdown did not cancel evaluation")
	}
}
