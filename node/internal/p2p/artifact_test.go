//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

type testSource func(context.Context, []byte, [32]byte, uint32) ([]byte, error)

type boundSource struct {
	id    *peer.Identity
	fetch testSource
	allow func([]byte, string) bool
}

func (s boundSource) AllowsRecipient(key []byte, dialed string) bool {
	return s.allow == nil || s.allow(key, dialed)
}

func TestArtifactReturnChannel(t *testing.T) {
	for _, addr := range []string{tcpAddr, quicAddr} {
		t.Run(addr, func(t *testing.T) {
			a, b := identity(t), identity(t)
			client := start(t, a, "artifacts", b, addr)
			remote := client.Contact()
			var calls atomic.Int32
			server, err := Start(t.Context(), b, Config{
				Enabled: true, Network: "artifacts", Listen: []string{addr}, Invited: []ed25519.PublicKey{a.Public()},
				Artifacts: boundSource{id: b, allow: func(key []byte, dialed string) bool {
					return bytes.Equal(key, remote.PublicKey) && slices.Contains(remote.Addrs, dialed)
				}, fetch: func(context.Context, []byte, [32]byte, uint32) ([]byte, error) {
					calls.Add(1)
					return []byte{7}, nil
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			ctx := t.Context()
			if data, err := client.FetchChunk(ctx, server.Contact(), [32]byte{1}, 0); err == nil || data != nil || calls.Load() != 0 {
				t.Fatal("inbound connection used the pinned source")
			}
		})
	}
}

func (s boundSource) MatchesSource(network string, id *peer.Identity) bool {
	return network == "artifacts" && id == s.id
}

func (s boundSource) Chunk(ctx context.Context, requester []byte, release [32]byte, index uint32) ([]byte, error) {
	return s.fetch(ctx, requester, release, index)
}

func artifactPair(t *testing.T, addr string, source testSource) (client, server *Host) {
	t.Helper()
	a, b := identity(t), identity(t)
	client = start(t, a, "artifacts", b, addr)
	server, err := Start(t.Context(), b, Config{
		Enabled: true, Network: "artifacts", Listen: []string{addr},
		Invited: []ed25519.PublicKey{a.Public()}, Artifacts: boundSource{id: b, fetch: source},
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

func TestArtifactDirectAndReverse(t *testing.T) {
	for name, addr := range map[string]string{"quic": quicAddr, "tcp": tcpAddr} {
		for _, reverse := range []bool{false, true} {
			mode := "direct"
			if reverse {
				mode = "inbound"
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				release := [32]byte{1, 2, 3}
				requesters := make(chan []byte, 4)
				client, source := artifactPair(t, addr, func(ctx context.Context, requester []byte, got [32]byte, index uint32) ([]byte, error) {
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) > probeTimeout || got != release {
						return nil, ErrDenied
					}
					select {
					case requesters <- requester:
					default:
						t.Error("excess source calls")
						return nil, ErrDenied
					}
					if index == 127 {
						return []byte{127}, nil
					}
					return bytes.Repeat([]byte{byte(index)}, 16<<10), nil
				})
				ctx, cancel := context.WithTimeout(t.Context(), probeTimeout)
				defer cancel()
				remote := source.Contact()
				if source.artifactProtocol() != "/bunker/artifacts/artifact-chunk/1.0.0" {
					t.Fatal("artifact protocol changed")
				}
				if _, err := client.FetchChunkOnInbound(ctx, remote.PublicKey, release, 0); !errors.Is(err, ErrDenied) || client.Stats().Connections != 0 {
					t.Fatal("inbound path initiated a connection", err)
				}
				fetch := func(index uint32) ([]byte, error) { return client.FetchChunk(ctx, remote, release, index) }
				if reverse {
					// Keep the initiating stream live while the other peer opens
					// reverse streams. Neither direction may disconnect the other.
					s, stop, err := source.openStream(ctx, client.Contact(), source.probe)
					if err != nil {
						t.Fatal(err)
					}
					defer stop()
					defer func() {
						defer s.Close()
						challenge := [32]byte{5}
						if put(s, challenge[:]) != nil || s.CloseWrite() != nil {
							t.Error("initial stream interrupted")
							return
						}
						if result, err := readBlock(s); err != nil || result != source.response(challenge) {
							t.Error("initial stream lost", err)
						}
					}()
					if addr == tcpAddr {
						if _, err := fetch(0); err == nil {
							t.Fatal("ephemeral source port treated as advertised TCP listener")
						}
					}
					fetch = func(index uint32) ([]byte, error) {
						return client.FetchChunkOnInbound(ctx, remote.PublicKey, release, index)
					}
				}
				var group sync.WaitGroup
				for _, index := range []uint32{0, 1, 126, 127} {
					group.Go(func() {
						got, err := fetch(index)
						n := 16 << 10
						if index == 127 {
							n = 1
						}
						if err != nil || !bytes.Equal(got, bytes.Repeat([]byte{byte(index)}, n)) {
							t.Errorf("chunk %d, size %d, err %v", index, len(got), err)
						}
					})
				}
				group.Wait()
				if len(requesters) != 4 || client.Stats().Connections != 1 {
					t.Fatal("unexpected callbacks or connections", len(requesters), client.Stats())
				}
				for range 4 {
					if requester := <-requesters; !bytes.Equal(requester, client.Contact().PublicKey) {
						t.Fatal("wrong authenticated requester")
					}
				}
				if !reverse {
					if _, err := client.FetchChunkOnInbound(ctx, remote.PublicKey, release, 0); !errors.Is(err, ErrDenied) {
						t.Fatal("outbound counted as inbound", err)
					}
					if s, stop, err := client.openStream(ctx, remote, "/bunker/other/artifact-chunk/1.0.0"); err == nil {
						stop()
						_ = s.Reset()
						t.Fatal("accepted another network's protocol")
					}
				}
				stale := remote
				stale.Addrs = client.Contact().Addrs
				if _, err := client.FetchChunk(ctx, stale, release, 0); err == nil {
					t.Fatal("wrong listener admitted")
				}
			})
		}
	}
}

func TestArtifactSourceBinding(t *testing.T) {
	id, other := identity(t), identity(t)
	source := boundSource{id: id, fetch: func(context.Context, []byte, [32]byte, uint32) ([]byte, error) {
		return nil, ErrDenied
	}}
	for _, tc := range []struct {
		name, network string
		hostID        *peer.Identity
	}{
		{"wrong identity", "artifacts", other},
		{"wrong network", "different", id},
		{"missing identity", "artifacts", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := Start(t.Context(), tc.hostID, Config{
				Enabled: true, Network: tc.network, Listen: []string{tcpAddr}, Artifacts: source,
			})
			if h != nil {
				_ = h.Close()
				t.Fatal("started a host with an incompatible source")
			}
			if !errors.Is(err, ErrConfig) {
				t.Fatal("expected configuration refusal", err)
			}
		})
	}
}

func TestArtifactDisabledAndUnauthorized(t *testing.T) {
	var calls atomic.Int32
	source := testSource(func(context.Context, []byte, [32]byte, uint32) ([]byte, error) {
		calls.Add(1)
		return []byte{1}, nil
	})
	if _, err := Start(t.Context(), nil, Config{Artifacts: boundSource{fetch: source}}); !errors.Is(err, ErrConfig) {
		t.Fatal("disabled config with source", err)
	}
	ctx := t.Context()
	client, server := artifactPair(t, tcpAddr, source)
	remote := server.Contact()
	release := [32]byte{1}
	if slices.Contains(client.transport.Mux().Protocols(), client.artifactProtocol()) {
		t.Fatal("client registered a source")
	}
	if data, err := server.FetchChunk(ctx, client.Contact(), release, 0); err == nil || data != nil {
		t.Fatal("client served data without a source", err)
	}
	if data, err := (&Host{}).FetchChunk(ctx, remote, release, 0); !errors.Is(err, ErrDisabled) || data != nil {
		t.Fatal("disabled host", err)
	}
	unknown := identity(t).Public()
	for _, contact := range []Contact{{PublicKey: remote.PublicKey}, {PublicKey: unknown, Addrs: remote.Addrs}, {PublicKey: remote.PublicKey, Addrs: []string{"/ip4/127.0.0.2/tcp/42"}}} {
		if _, err := client.FetchChunk(ctx, contact, release, 0); !errors.Is(err, ErrDenied) {
			t.Fatal("bad contact", err)
		}
	}
	if _, err := client.FetchChunkOnInbound(ctx, unknown, release, 0); !errors.Is(err, ErrDenied) {
		t.Fatal("unknown inbound peer", err)
	}
	if _, err := client.FetchChunk(ctx, remote, [32]byte{}, 0); !errors.Is(err, ErrDenied) {
		t.Fatal("zero release", err)
	}
	if _, err := client.FetchChunk(ctx, remote, release, maxArtifactChunks); !errors.Is(err, ErrDenied) {
		t.Fatal("oversized index", err)
	}
	other := start(t, identity(t), "artifacts", server.identity, tcpAddr)
	if _, err := other.FetchChunk(ctx, remote, release, 0); err == nil {
		t.Fatal("server accepted uninvited requester")
	}
	if calls.Load() != 0 {
		t.Fatal("unauthorized source access")
	}
}

func TestArtifactMalformedRequestsAndSourceFailures(t *testing.T) {
	var calls atomic.Int32
	a, b := artifactPair(t, tcpAddr, func(_ context.Context, _ []byte, _ [32]byte, index uint32) ([]byte, error) {
		calls.Add(1)
		switch index {
		case 0:
			return nil, nil
		case 1:
			return make([]byte, (16<<10)+1), nil
		default:
			return []byte{1}, errors.New("source details")
		}
	})
	valid := [68]byte{0: 1, 32: 2}
	noNonce, noRelease, overflow := valid, valid, valid
	noNonce[0], noRelease[32] = 0, 0
	// 4096 transfers cover the largest object. The next index is refused.
	binary.BigEndian.PutUint32(overflow[64:], 4096)
	for _, raw := range [][]byte{valid[:67], append(valid[:], 0), noNonce[:], noRelease[:], overflow[:]} {
		ctx, cancel := context.WithTimeout(t.Context(), probeTimeout)
		s, stop, err := a.openStream(ctx, b.Contact(), a.artifactProtocol())
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if put(s, raw) != nil || s.CloseWrite() != nil {
			cancel()
			t.Fatal("request not delivered")
		}
		result, err := io.ReadAll(io.LimitReader(s, 1))
		stop()
		_ = s.Close()
		cancel()
		if err == nil || len(result) != 0 {
			t.Fatal("malformed request not reset", err)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("malformed request reached source")
	}
	// The last valid index reaches the source like any other.
	for _, index := range []uint32{0, 1, 2, 4095} {
		if data, err := a.FetchChunk(t.Context(), b.Contact(), [32]byte{2}, index); !errors.Is(err, ErrDenied) || data != nil {
			t.Fatal("source failure was not sanitized", err)
		}
	}
	if calls.Load() != 4 {
		t.Fatal("source checks not exercised")
	}
}

func TestArtifactRejectsReplayAndMalformedReplies(t *testing.T) {
	a, b := pair(t, tcpAddr)
	var calls atomic.Int32
	retained := make(chan []byte, 1)
	b.transport.Mux().AddHandler(b.artifactProtocol(), func(_ protocol.ID, rw io.ReadWriteCloser) error {
		req, err := io.ReadAll(io.LimitReader(rw, 69))
		if err != nil || len(req) != 68 {
			return ErrDenied
		}
		reply := append(req, 0, 1, 42)
		switch calls.Add(1) {
		case 1:
			retained <- reply
		case 2:
			reply = <-retained
		case 3:
			reply[0] ^= 1
		case 4:
			reply[32] ^= 1
		case 5:
			reply[67] ^= 1
		case 6:
			reply = reply[:70]
			reply[69] = 0
		case 7:
			reply[69] = 2
		case 8:
			reply = append(reply, 0)
		case 9:
			reply = reply[:10]
		case 10:
			reply = append(reply, make([]byte, 16<<10)...)
			binary.BigEndian.PutUint16(reply[68:], (16<<10)+1)
		}
		return put(rw, reply)
	})
	for i := 1; i <= 10; i++ {
		data, err := a.FetchChunk(t.Context(), b.Contact(), [32]byte{3}, 1)
		if i == 1 {
			if err != nil || !bytes.Equal(data, []byte{42}) {
				t.Fatal("control reply", err)
			}
		} else if err == nil || data != nil {
			t.Fatal("accepted invalid reply", i)
		}
	}
	if calls.Load() != 10 {
		t.Fatal("missing reply cases")
	}
}

func TestArtifactCancellationAndTimeout(t *testing.T) {
	entered := make(chan struct{}, 2)
	done := make(chan error, 2)
	a, b := artifactPair(t, tcpAddr, func(ctx context.Context, _ []byte, _ [32]byte, _ uint32) ([]byte, error) {
		entered <- struct{}{}
		<-ctx.Done()
		done <- ctx.Err()
		return []byte{1}, nil
	})
	remote := b.Contact()
	release := [32]byte{2}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.FetchChunk(ctx, remote, release, 0); !errors.Is(err, context.Canceled) || a.Stats().Connections != 0 {
		t.Fatal("canceled fetch dialed", err)
	}
	for range cap(a.calls) {
		a.calls <- struct{}{}
	}
	if _, err := a.FetchChunk(t.Context(), remote, release, 0); !errors.Is(err, ErrBusy) || a.Stats().Connections != 0 {
		t.Fatal("capacity did not stop fetch", err)
	}
	for range cap(a.calls) {
		<-a.calls
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := a.FetchChunk(ctx, remote, release, 0)
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(probeTimeout):
		t.Fatal("no request")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) || len(a.calls) != 0 {
			t.Fatal("active fetch cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("fetch ignored cancellation")
	}
	// Resetting a stream after FIN cannot cancel a source already computing.
	// Bound that work with an independent, host-owned deadline.
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("source deadline", err)
		}
	case <-time.After(probeTimeout + time.Second):
		t.Fatal("unbounded source")
	}
	short, stop := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer stop()
	start := time.Now()
	if data, err := a.FetchChunk(short, remote, release, 0); err == nil || data != nil || time.Since(start) > time.Second || len(a.calls) != 0 || len(entered) != 1 {
		t.Fatal("client deadline or cleanup", err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("server cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closing server ignored by source")
	}
}
