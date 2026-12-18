//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/runtime/paper"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// Transport-only fixture. The lease service separately owns activation and
// runtime authorization. None of these synthetic answers asserts execution.
type testPaperHandler func(context.Context, []byte, PaperRequest) ([]byte, error)

type testPaperService struct {
	network string
	id      *peer.Identity
	run     testPaperHandler
}

func (s testPaperService) MatchesPaper(network string, id *peer.Identity) bool {
	return network == s.network && id == s.id
}
func (s testPaperService) QueryPaper(ctx context.Context, key []byte, r PaperRequest) ([]byte, error) {
	return s.run(ctx, key, r)
}

func paperPair(t *testing.T, run testPaperHandler, listen ...string) (*Host, *Host) {
	t.Helper()
	a, b := identity(t), identity(t)
	client := start(t, a, "offers", b, listen...)
	ad := offerFixture(t, b, provider.ProviderOnly, &atomic.Bool{})
	server, err := Start(t.Context(), b, Config{
		Enabled: true, Network: "offers", Listen: listen, Invited: []ed25519.PublicKey{a.Public()},
		Advertiser: ad, Paper: testPaperService{"offers", b, run},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	return client, server
}

func paperQuery(t *testing.T, server *Host) PaperRequest {
	t.Helper()
	endpoint, err := ReadinessEndpoint(server.NetworkID(), server.Contact())
	if err != nil {
		t.Fatal(err)
	}
	return PaperRequest{Agent: [32]byte{1}, Release: [32]byte{2}, Activation: [32]byte{3}, Endpoint: endpoint, Generation: 1<<53 + 1, Route: "search", Input: []byte("peer")}
}

func TestPaperApplicationExchange(t *testing.T) {
	for name, addr := range map[string]string{"quic": quicAddr, "tcp": tcpAddr} {
		t.Run(name, func(t *testing.T) {
			type call struct {
				key []byte
				req PaperRequest
			}
			inbound := make(chan call, 1)
			client, server := paperPair(t, func(ctx context.Context, key []byte, r PaperRequest) ([]byte, error) {
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 10*time.Second {
					return nil, ErrDenied
				}
				inbound <- call{key, r}
				if r.Route == "document" {
					return bytes.Repeat([]byte("d"), paper.MaxReply), nil
				}
				if len(r.Input) == 0 {
					return []byte{}, nil
				}
				return []byte("p002\np003"), nil
			}, addr)
			if client.paperProtocol() != "/bunker/offers/app/paper-index/1.0.0" || PaperExchangeOverhead != 337 {
				t.Fatal("wire format changed")
			}
			req := paperQuery(t, server)
			for _, test := range []struct {
				route       string
				input, want []byte
			}{
				{"search", nil, []byte{}},
				{"search", bytes.Repeat([]byte("a"), paper.MaxInput), []byte("p002\np003")},
				{"search", []byte("/bunker/offers/probe/1.0.0\nstop"), []byte("p002\np003")},
				{"document", []byte("p002"), bytes.Repeat([]byte("d"), paper.MaxReply)},
			} {
				req.Route, req.Input = test.route, test.input
				out, err := client.QueryPaper(t.Context(), server.Contact(), req)
				if err != nil || out == nil || !bytes.Equal(out, test.want) {
					t.Fatal(test.route, len(test.input), len(out), err)
				}
				seen := <-inbound
				got := seen.req
				if !bytes.Equal(seen.key, client.Contact().PublicKey) || got.Agent != req.Agent || got.Release != req.Release ||
					got.Activation != req.Activation || got.Generation != req.Generation || got.Endpoint != req.Endpoint ||
					got.Route != req.Route || !bytes.Equal(got.Input, req.Input) {
					t.Fatal("changed query or caller")
				}
			}
			if server.Stats().Received != 0 || client.Stats().Connections != 1 {
				t.Fatal("application data reached probe handler")
			}
		})
	}
}

func TestPaperCheckedAuthorization(t *testing.T) {
	var authorized, served atomic.Int32
	client, server := paperPair(t, func(_ context.Context, _ []byte, req PaperRequest) ([]byte, error) {
		if authorized.Load() != 1 || string(req.Input) != "peer" {
			return nil, ErrDenied
		}
		served.Add(1)
		return []byte("p002"), nil
	}, tcpAddr)
	request := paperQuery(t, server)
	if data, err := client.QueryPaperChecked(t.Context(), server.Contact(), request, nil); data != nil ||
		err != ErrDenied || client.Stats().Connections != 0 {
		t.Fatal("missing policy did not fail before dial", err)
	}
	authorize := func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > probeTimeout {
			return ErrDenied
		}
		authorized.Add(1)
		return ctx.Err()
	}
	data, err := client.QueryPaperChecked(t.Context(), server.Contact(), request, authorize)
	if err != nil || string(data) != "p002" || authorized.Load() != 1 || served.Load() != 1 {
		t.Fatal("valid checked request did not reach service exactly once", err)
	}
}

func TestPaperCheckedDenialBeforeFrame(t *testing.T) {
	for transport, addr := range map[string]string{"quic": quicAddr, "tcp": tcpAddr} {
		for _, scenario := range []string{"revoked", "cancel", "invalid-challenge"} {
			t.Run(transport+"/"+scenario, func(t *testing.T) {
				client, remote := pair(t, addr)
				request := paperQuery(t, remote)
				var negotiating atomic.Bool
				received := make(chan int, 1)
				remote.transport.Mux().AddHandler(remote.paperProtocol(), func(_ protocol.ID, rw io.ReadWriteCloser) error {
					// Change the authorization state after protocol selection,
					// before releasing the nonce required for a valid request.
					negotiating.Store(true)
					nonce := [32]byte{9}
					if scenario == "invalid-challenge" {
						nonce = [32]byte{}
					}
					if err := put(rw, nonce[:]); err != nil {
						return err
					}
					var first [1]byte
					n, _ := rw.Read(first[:])
					received <- n
					return ErrDenied
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				calls := 0
				authorize := func(check context.Context) error {
					calls++
					if !negotiating.Load() || check.Err() != nil {
						t.Error("authorization outside live post-challenge window")
					}
					if scenario == "cancel" {
						cancel()
						return nil // the client must still recheck cancellation
					}
					return errors.New("private local policy failure")
				}
				out, err := client.QueryPaperChecked(ctx, remote.Contact(), request, authorize)
				want, count := ErrDenied, 1
				if scenario == "cancel" {
					want = context.Canceled
				} else if scenario == "invalid-challenge" {
					count = 0
				}
				if out != nil || err != want || calls != count || len(client.calls) != 0 {
					t.Fatal("unexpected refusal, authorization count or leaked slot", err, calls)
				}
				select {
				case n := <-received:
					if n != 0 {
						t.Fatal("refusal exposed bytes to the remote")
					}
				case <-time.After(probeTimeout):
					t.Fatal("peer did not observe stream closure")
				}
			})
		}
	}
}

func TestPaperDisabledAndIsolated(t *testing.T) {
	a, b := identity(t), identity(t)
	f := readinessFixture(t, a, b)
	for _, cfg := range []Config{
		{Paper: testPaperService{}},
		{Enabled: true, Network: "offers", Listen: []string{tcpAddr}, Paper: testPaperService{"offers", b, nil}},
		{Enabled: true, Network: "offers", Listen: []string{tcpAddr}, Advertiser: f.ad, Paper: testPaperService{"other", b, nil}},
		{Enabled: true, Network: "offers", Listen: []string{tcpAddr}, Advertiser: f.ad, Paper: testPaperService{"offers", a, nil}},
		{Enabled: true, Network: "offers", OutboundOnly: true, Advertiser: f.ad, Paper: testPaperService{"offers", b, nil}},
	} {
		if h, err := Start(t.Context(), b, cfg); !errors.Is(err, ErrConfig) {
			if h != nil {
				_ = h.Close()
			}
			t.Fatal("accepted unbound service", err)
		}
	}
	client := start(t, a, "offers", b, tcpAddr)
	server := f.listen(t, tcpAddr)
	if slices.Contains(server.transport.Mux().Protocols(), server.paperProtocol()) {
		t.Fatal("readiness alone exposed public route")
	}
	if data, err := client.QueryPaper(t.Context(), server.Contact(), paperQuery(t, server)); err == nil || data != nil || f.calls.Load() != 0 {
		t.Fatal("application request reached readiness", err)
	}
	if _, err := (&Host{}).QueryPaper(t.Context(), server.Contact(), paperQuery(t, server)); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
}

func TestPaperRequestScope(t *testing.T) {
	var calls atomic.Int32
	client, server := paperPair(t, func(context.Context, []byte, PaperRequest) ([]byte, error) {
		calls.Add(1)
		return []byte{}, nil
	}, tcpAddr, quicAddr)
	original := paperQuery(t, server)
	deny := func(c Contact, r PaperRequest) {
		t.Helper()
		if data, err := client.QueryPaper(t.Context(), c, r); err == nil || data != nil {
			t.Fatal("accepted untrusted scope")
		}
	}
	for _, mutate := range []func(*PaperRequest){
		func(r *PaperRequest) { r.Agent = [32]byte{} },
		func(r *PaperRequest) { r.Release = [32]byte{} },
		func(r *PaperRequest) { r.Activation = [32]byte{} },
		func(r *PaperRequest) { r.Endpoint[0] ^= 1 },
		func(r *PaperRequest) { r.Generation = 0 },
		func(r *PaperRequest) { r.Generation = math.MaxUint64 },
		func(r *PaperRequest) { r.Route = "stop" },
		func(r *PaperRequest) { r.Route = "/bunker/offers/paper-readiness/1.0.0" },
		func(r *PaperRequest) { r.Route = "search\x00drain" },
		func(r *PaperRequest) { r.Route = "document"; r.Input = []byte("../p002") },
		func(r *PaperRequest) { r.Input = []byte{0xff} },
		func(r *PaperRequest) { r.Input = make([]byte, paper.MaxInput+1) },
	} {
		r := original
		mutate(&r)
		deny(server.Contact(), r)
	}
	for _, remote := range []Contact{client.Contact(), {PublicKey: identity(t).Public(), Addrs: server.Contact().Addrs}} {
		r := original
		r.Endpoint, _ = ReadinessEndpoint("offers", remote)
		deny(remote, r)
	}
	if client.Stats().Connections != 0 {
		t.Fatal("dialed on local refusal")
	}
	subset := server.Contact()
	subset.Addrs = subset.Addrs[:1]
	r := original
	r.Endpoint, _ = ReadinessEndpoint("offers", subset)
	deny(subset, r)
	other := start(t, identity(t), "offers", server.identity, tcpAddr)
	if _, err := other.QueryPaper(t.Context(), server.Contact(), original); err == nil {
		t.Fatal("uninvited requester")
	}
	if calls.Load() != 0 {
		t.Fatal("invalid scope reached service")
	}
}

func TestPaperRejectsMalformedRequests(t *testing.T) {
	var calls atomic.Int32
	client, server := paperPair(t, func(context.Context, []byte, PaperRequest) ([]byte, error) {
		calls.Add(1)
		return []byte("p001"), nil
	}, tcpAddr)
	r := paperQuery(t, server)
	var old [32]byte
	for _, kind := range []string{"valid", "replay", "client", "requester", "provider", "agent", "release", "activation", "endpoint", "generation", "route", "document", "utf8", "short", "long", "overflow", "truncated"} {
		ctx, cancel := context.WithTimeout(t.Context(), probeTimeout)
		s, stop, err := client.openStream(ctx, server.Contact(), client.paperProtocol())
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var nonce [32]byte
		if _, err := io.ReadFull(s, nonce[:]); err != nil || nonce == old {
			cancel()
			t.Fatal("server nonce", err)
		}
		buf := make([]byte, 269+len(r.Input))
		copy(buf, nonce[:])
		buf[32] = 2
		copy(buf[64:], client.Contact().PublicKey)
		copy(buf[96:], server.Contact().PublicKey)
		copy(buf[128:], r.Agent[:])
		copy(buf[160:], r.Release[:])
		copy(buf[192:], r.Activation[:])
		copy(buf[224:], r.Endpoint[:])
		binary.BigEndian.PutUint64(buf[256:], r.Generation)
		buf[264] = 1
		binary.BigEndian.PutUint32(buf[265:], uint32(len(r.Input)))
		copy(buf[269:], r.Input)
		switch kind {
		case "valid":
			old = nonce
		case "replay":
			copy(buf, old[:])
		case "client":
			clear(buf[32:64])
		case "requester":
			buf[64] ^= 1
		case "provider":
			buf[96] ^= 1
		case "agent":
			clear(buf[128:160])
		case "release":
			clear(buf[160:192])
		case "activation":
			clear(buf[192:224])
		case "endpoint":
			buf[224] ^= 1
		case "generation":
			clear(buf[256:264])
		case "route":
			buf[264] = 3
		case "document":
			buf[264] = 2
		case "utf8":
			buf[269] = 0xff
		case "short":
			buf = buf[:len(buf)-1]
		case "long":
			buf = append(buf, 0)
		case "overflow":
			binary.BigEndian.PutUint32(buf[265:], math.MaxUint32)
		case "truncated":
			buf = buf[:200]
		}
		if put(s, buf) != nil || s.CloseWrite() != nil {
			cancel()
			t.Fatal("write", kind)
		}
		answer, err := io.ReadAll(io.LimitReader(s, 41))
		stop()
		_ = s.Close()
		cancel()
		if kind == "valid" {
			if err != nil || len(answer) != 40 {
				t.Fatal("valid frame failed", err)
			}
		} else if err == nil || len(answer) > 0 {
			t.Fatal("malformed frame yielded data", kind)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("unauthorized invocation", calls.Load())
	}
}

func TestPaperRejectsMalformedReplies(t *testing.T) {
	client, rogue := pair(t, tcpAddr)
	r := paperQuery(t, rogue)
	var calls atomic.Int32
	first := make(chan []byte, 1)
	rogue.transport.Mux().AddHandler(rogue.paperProtocol(), func(_ protocol.ID, rw io.ReadWriteCloser) error {
		// Even a server reusing its own nonce cannot replay the first reply.
		n := calls.Add(1)
		nonce := [32]byte{7}
		if n == 10 {
			nonce = [32]byte{}
		}
		if err := put(rw, nonce[:]); err != nil || n == 10 {
			return err
		}
		request, err := io.ReadAll(io.LimitReader(rw, 274))
		if err != nil || len(request) != 273 {
			return ErrDenied
		}
		if n == 3 {
			request[269] ^= 1
		}
		tag := sha256.Sum256(append([]byte("bunker/app/paper-index/reply/v1\x00"), request...))
		buf := append(tag[:], 0, 0, 0, 4, 'p', '0', '0', '1')
		switch n {
		case 1:
			first <- buf
		case 2:
			buf = <-first
		case 4:
			buf = buf[:39]
		case 5:
			buf = append(buf, 0)
		case 6:
			binary.BigEndian.PutUint32(buf[32:], paper.MaxReply+1)
		case 7:
			copy(buf[36:], "stop")
		case 8:
			buf = buf[:12]
		case 9:
			buf[36] = 0xff
		}
		return put(rw, buf)
	})
	for i := 1; i <= 10; i++ {
		data, err := client.QueryPaper(t.Context(), rogue.Contact(), r)
		if i == 1 {
			if err != nil || string(data) != "p001" {
				t.Fatal("control reply", err)
			}
		} else if err == nil || data != nil {
			t.Fatal("invalid response", i)
		}
	}
	if calls.Load() != 10 {
		t.Fatal("missing response cases")
	}
}

func TestPaperServiceErrorsFailClosed(t *testing.T) {
	var calls atomic.Int32
	a, b := paperPair(t, func(context.Context, []byte, PaperRequest) ([]byte, error) {
		switch calls.Add(1) {
		case 1:
			return nil, nil
		case 2:
			return []byte{}, nil
		case 3:
			return []byte("control\n"), nil
		case 4:
			return bytes.Repeat([]byte("d"), paper.MaxReply+1), nil
		default:
			return []byte("private"), errors.New("private service fault")
		}
	}, tcpAddr)
	r := paperQuery(t, b)
	r.Route, r.Input = "document", []byte("p002")
	for range 5 {
		if data, err := a.QueryPaper(t.Context(), b.Contact(), r); !errors.Is(err, ErrDenied) || data != nil {
			t.Fatal("invalid reply or service error escaped", err)
		}
	}
	if calls.Load() != 5 {
		t.Fatal("missing service cases")
	}
}

func TestPaperDocumentMissing(t *testing.T) {
	for name, addr := range map[string]string{"quic": quicAddr, "tcp": tcpAddr} {
		t.Run(name, func(t *testing.T) {
			client, server := paperPair(t, func(_ context.Context, _ []byte, r PaperRequest) ([]byte, error) {
				switch string(r.Input) {
				case "p001":
					return []byte("title"), nil
				case "p002":
					return []byte("unexpected"), paper.ErrMissing
				case "p003":
					return nil, errors.Join(paper.ErrMissing, ErrDenied)
				default:
					return nil, paper.ErrMissing
				}
			}, addr)
			r := paperQuery(t, server)
			r.Route, r.Input = "document", []byte("p999")
			if data, err := client.QueryPaper(t.Context(), server.Contact(), r); err != paper.ErrMissing || data != nil {
				t.Fatal("document absence lost", err)
			}
			for _, bad := range []struct{ route, input string }{
				{"search", "p999"}, {"document", "p002"}, {"document", "p003"},
			} {
				r.Route, r.Input = bad.route, []byte(bad.input)
				if data, err := client.QueryPaper(t.Context(), server.Contact(), r); err != ErrDenied || data != nil {
					t.Fatal("ambiguous response", err)
				}
			}
			r.Route, r.Input = "document", []byte("p001")
			if data, err := client.QueryPaper(t.Context(), server.Contact(), r); err != nil || string(data) != "title" {
				t.Fatal("subsequent document", err)
			}
		})
	}
}

func TestPaperMissingWire(t *testing.T) {
	client, rogue := pair(t, tcpAddr)
	r := paperQuery(t, rogue)
	r.Route, r.Input = "document", []byte("p999")
	var calls atomic.Int32
	first := make(chan []byte, 1)
	wrote, finish := make(chan struct{}), make(chan struct{})
	defer close(finish)
	rogue.transport.Mux().AddHandler(rogue.paperProtocol(), func(_ protocol.ID, rw io.ReadWriteCloser) error {
		nonce := [32]byte{7}
		if err := put(rw, nonce[:]); err != nil {
			return err
		}
		request, err := io.ReadAll(io.LimitReader(rw, 274))
		if err != nil || len(request) != 273 {
			return ErrDenied
		}
		tag := sha256.Sum256(append([]byte("bunker/app/paper-index/reply/v1\x00"), request...))
		frame := append(tag[:], 0xff, 0xff, 0xff, 0xff)
		switch calls.Add(1) {
		case 1:
			first <- frame
		case 2:
			frame = <-first
		case 3:
			frame[0] ^= 1
		case 4:
			frame = append(frame, 0)
		case 5:
			frame[35]--
		case 6:
			frame = frame[:35]
		case 7:
			// A genuine binding for a search cannot carry this status.
		case 8:
			if err := put(rw, frame); err != nil {
				return err
			}
			close(wrote)
			<-finish // withhold FIN until the client has cancelled
			return nil
		}
		return put(rw, frame)
	})
	for i := 1; i <= 7; i++ {
		if i == 7 {
			r.Route = "search"
		}
		data, err := client.QueryPaper(t.Context(), rogue.Contact(), r)
		if data != nil || i == 1 && err != paper.ErrMissing || i != 1 && err != ErrDenied {
			t.Fatal("invalid missing status handling", i, err)
		}
	}
	r.Route = "document"
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := client.QueryPaper(ctx, rogue.Contact(), r)
		result <- err
	}()
	select {
	case <-wrote:
	case <-time.After(probeTimeout):
		t.Fatal("missing header")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("missing status accepted before FIN", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiting for FIN ignored cancellation")
	}
}

func TestPaperCancellationAndConcurrency(t *testing.T) {
	const count = 4
	entered, done := make(chan struct{}, count), make(chan struct{}, count)
	client, server := paperPair(t, func(ctx context.Context, _ []byte, _ PaperRequest) ([]byte, error) {
		select {
		case entered <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		<-ctx.Done()
		done <- struct{}{}
		return []byte("p001"), nil
	}, quicAddr)
	r := paperQuery(t, server)
	remote := server.Contact()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.QueryPaper(ctx, remote, r); !errors.Is(err, context.Canceled) || client.Stats().Connections > 0 {
		t.Fatal("pre-canceled dial", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	results := make(chan error, count)
	for range count {
		go func() {
			out, err := client.QueryPaper(ctx, remote, r)
			if out != nil {
				err = errors.New("canceled output")
			}
			results <- err
		}()
	}
	for range count {
		select {
		case <-entered:
		case <-time.After(probeTimeout):
			t.Fatal("missing evaluation")
		}
	}
	short, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if _, err := client.QueryPaper(short, remote, r); err == nil || short.Err() != nil || len(entered) != 0 {
		t.Fatal("application capacity overrun", err)
	}
	if _, err := client.Probe(t.Context(), remote); err != nil {
		t.Fatal("application load blocked probe", err)
	}
	cancel()
	for range count {
		select {
		case err := <-results:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("ignored client cancellation")
		}
	}
	if len(client.calls) != 0 {
		t.Fatal("leaked outgoing slot")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	for range count {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("server shutdown ignored")
		}
	}
}

func TestPaperDeadlines(t *testing.T) {
	a, b := paperPair(t, func(ctx context.Context, _ []byte, _ PaperRequest) ([]byte, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(probeTimeout + 200*time.Millisecond):
			return []byte("p001"), nil
		}
	}, tcpAddr)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	s, stop, err := a.openStream(ctx, b.Contact(), a.paperProtocol())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	defer s.Close()
	var nonce [32]byte
	if _, err := io.ReadFull(s, nonce[:]); err != nil {
		t.Fatal(err)
	}
	// An idle input frame times out while a second stream is completing
	// a legitimate worker call longer than the initial frame allowance.
	if out, err := a.QueryPaper(ctx, b.Contact(), paperQuery(t, b)); err != nil || string(out) != "p001" {
		t.Fatal("worker deadline", err)
	}
	if n, err := s.Read(nonce[:]); err == nil || n != 0 || ctx.Err() != nil {
		t.Fatal("stalled input frame", err)
	}
}
