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
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/protocol"
)

func watchPair(t *testing.T, addr string, fn WatchHandler) (*Host, *Host) {
	t.Helper()
	a, b := identity(t), identity(t)
	listener, err := Start(t.Context(), b, Config{
		Enabled: true, Network: "isolated", Listen: []string{addr},
		Invited: []ed25519.PublicKey{a.Public()}, Watch: fn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Error(err)
		}
	})
	return start(t, a, "isolated", b, addr), listener
}

func TestWatchOptIn(t *testing.T) {
	id := identity(t)
	for _, cfg := range []Config{
		{}, {Enabled: true, Network: "isolated", OutboundOnly: true},
		{Enabled: true, Network: "isolated", Listen: []string{tcpAddr}, ProbeRelay: true},
		{Enabled: true, Network: "isolated", Listen: []string{tcpAddr}, MailboxOnly: true},
	} {
		cfg.Watch = func(context.Context, ed25519.PublicKey, []byte) error { return nil }
		if h, err := Start(t.Context(), id, cfg); !errors.Is(err, ErrConfig) {
			if h != nil {
				_ = h.Close()
			}
			t.Fatal("enabled incompatible watcher", err)
		}
	}
	client, noListener := pair(t, tcpAddr)
	if err := client.SendWatch(t.Context(), noListener.Contact(), []byte("x")); err == nil {
		t.Fatal("accepted without handler")
	}
}

func TestWatchDelivery(t *testing.T) {
	var calls atomic.Int32
	got := make(chan ed25519.PublicKey, 1)
	payload := bytes.Repeat([]byte{7}, MaxWatchBytes)
	localErr := errors.New("reader rejection")
	client, server := watchPair(t, quicAddr, func(ctx context.Context, key ed25519.PublicKey, report []byte) error {
		calls.Add(1)
		if end, ok := ctx.Deadline(); !ok || time.Until(end) > probeTimeout || !bytes.Equal(report, payload) {
			return localErr
		}
		select {
		case got <- key:
		default:
			return localErr
		}
		clear(report)
		return nil
	})
	remote := server.Contact()
	for _, report := range [][]byte{nil, make([]byte, MaxWatchBytes+1)} {
		if !errors.Is(client.SendWatch(t.Context(), remote, report), ErrDenied) {
			t.Fatal("report size not bounded")
		}
	}
	stranger := server.Contact()
	stranger.PublicKey = identity(t).Public()
	if !errors.Is(client.SendWatch(t.Context(), stranger, payload), ErrDenied) {
		t.Fatal("uninvited watcher destination")
	}
	if err := client.SendWatch(t.Context(), remote, payload); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(<-got, client.Contact().PublicKey) {
		t.Fatal("incorrect authenticated watcher")
	}
	if err := client.SendWatch(t.Context(), remote, []byte{1}); err == nil || errors.Is(err, localErr) || err.Error() == localErr.Error() {
		t.Fatal("did not mask rejection", err)
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected report count", calls.Load())
	}
}

func TestWatchRequestFraming(t *testing.T) {
	var calls atomic.Int32
	client, server := watchPair(t, tcpAddr, func(context.Context, ed25519.PublicKey, []byte) error { calls.Add(1); return nil })
	var old [32]byte
	for _, kind := range []string{"valid", "replay", "client", "same", "sender", "receiver", "empty", "short", "trailing", "oversize"} {
		ctx, cancel := context.WithTimeout(t.Context(), probeTimeout)
		s, stop, err := client.openStream(ctx, server.Contact(), client.watchProtocol())
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		frame := make([]byte, watchHeader+1)
		if _, err := io.ReadFull(s, frame[:32]); err != nil || [32]byte(frame[:32]) == old {
			cancel()
			t.Fatal("nonce", err)
		}
		frame[32] = 2
		copy(frame[64:], client.Contact().PublicKey)
		copy(frame[96:], server.Contact().PublicKey)
		binary.BigEndian.PutUint32(frame[128:], 1)
		switch kind {
		case "valid":
			old = [32]byte(frame[:32])
		case "replay":
			copy(frame, old[:])
		case "client":
			clear(frame[32:64])
		case "same":
			copy(frame[32:], frame[:32])
		case "sender":
			frame[64] ^= 1
		case "receiver":
			frame[96] ^= 1
		case "empty":
			clear(frame[128:])
			frame = frame[:watchHeader]
		case "short":
			frame = frame[:watchHeader]
		case "trailing":
			frame = append(frame, 7)
		case "oversize":
			binary.BigEndian.PutUint32(frame[128:], ^uint32(0))
		}
		if put(s, frame) != nil {
			cancel()
			t.Fatal("write", kind)
		}
		_ = s.CloseWrite()
		got, err := readBlock(s)
		stop()
		_ = s.Close()
		cancel()
		if kind == "valid" {
			expected := sha256.Sum256(append([]byte("/bunker/isolated/paper-watch/1.0.0\x00reply\x00tcp\x00"), frame...))
			if err != nil || got != expected {
				t.Fatal("invalid acknowledgement", err)
			}
		} else if err == nil {
			t.Fatal("acknowledged malformed report", kind)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("invalid report reached callback")
	}
}

func TestWatchStaleAcknowledgement(t *testing.T) {
	client, server := pair(t, tcpAddr)
	first := make(chan [32]byte, 1)
	var calls atomic.Int32
	server.transport.Mux().AddHandler(server.watchProtocol(), func(pid protocol.ID, rw io.ReadWriteCloser) error {
		nonce := [32]byte{1}
		if put(rw, nonce[:]) != nil {
			return ErrDenied
		}
		frame, err := paperBody(rw, watchHeader+1, watchHeader+1)
		if err != nil {
			return err
		}
		sum := listingBinding(pid, "tcp", frame)
		switch calls.Add(1) {
		case 1:
			first <- sum
		case 2:
			sum = <-first
		case 3:
			return put(rw, append(sum[:], 0))
		}
		return put(rw, sum[:])
	})
	for i := range 3 {
		if err := client.SendWatch(t.Context(), server.Contact(), []byte{4}); (err == nil) != (i == 0) {
			t.Fatal("acknowledgement", i, err)
		}
	}
}

func TestWatchLimitsAndCancellation(t *testing.T) {
	entered, stopped := make(chan struct{}, 2), make(chan struct{}, 2)
	client, server := watchPair(t, tcpAddr, func(ctx context.Context, _ ed25519.PublicKey, _ []byte) error {
		select {
		case entered <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		<-ctx.Done()
		stopped <- struct{}{}
		return ctx.Err()
	})
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	remote := server.Contact()
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- client.SendWatch(parent, remote, []byte{1}) }()
		select {
		case <-entered:
		case <-time.After(probeTimeout):
			t.Fatal("handler unavailable")
		}
	}
	short, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if err := client.SendWatch(short, remote, []byte{3}); err == nil || short.Err() != nil || len(entered) != 0 {
		t.Fatal("inbound capacity exceeded", err)
	}
	if _, err := client.Probe(t.Context(), remote); err != nil {
		t.Fatal("watch blocked transport probe", err)
	}
	cancel()
	for range 2 {
		select {
		case err := <-results:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("caller cancellation ignored")
		}
	}
	if len(client.calls) != 0 {
		t.Fatal("leaked outgoing slot")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case <-stopped:
		case <-time.After(time.Second):
			t.Fatal("listener shutdown ignored")
		}
	}
}
