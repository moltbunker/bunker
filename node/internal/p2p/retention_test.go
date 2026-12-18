//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/runtime/paper"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// A transport fixture with real signed leases and acknowledgements. Actual
// local storage and activation policy belong to the lease service.
type retentionFixture struct {
	*readyFixture
	retained atomic.Int32
	compact  [32]byte
}

func (f *retentionFixture) MatchesRetention(network string, id *peer.Identity) bool {
	return f != nil && f.MatchesReadiness(network, id)
}

func (f *retentionFixture) ProbeRetention(ctx context.Context, key []byte, p peer.Probe) ([]byte, error) {
	f.retained.Add(1)
	if p.Slot != f.slot || p.Receipt != sha256.Sum256(f.receipt) || !bytes.Equal(key, f.slot.Requester[:]) || ctx.Err() != nil {
		return nil, ErrDenied
	}
	if f.compact != [32]byte{} {
		return f.id.SignRetentionFor(p, f.compact, paper.CompactBytes, time.Now())
	}
	return f.id.SignRetention(p, time.Now())
}

func (f *retentionFixture) config(addr string) Config {
	return Config{Enabled: true, Network: f.slot.Network, Listen: []string{addr}, Invited: []ed25519.PublicKey{f.slot.Requester[:]}, Advertiser: f.ad, Retention: f}
}

func (f *retentionFixture) serve(t *testing.T, addr string, ready bool) *Host {
	t.Helper()
	cfg := f.config(addr)
	if ready {
		cfg.Readiness = f.readyFixture
	}
	server, err := Start(t.Context(), f.id, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Error(err)
		}
	})
	return server
}

func TestRetentionTransportPinsSelectedBuild(t *testing.T) {
	decode := func(s string) [32]byte {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatal("invalid reviewed digest")
		}
		return [32]byte(b)
	}
	compact, reference := decode(paper.CompactSHA256), decode(paper.ComponentSHA256)
	for _, servesCompact := range []bool{false, true} {
		a, b := identity(t), identity(t)
		f := &retentionFixture{readyFixture: stageFixture(t, a, b, 2)}
		if servesCompact {
			f.compact = compact
		}
		client := start(t, a, "offers", b, tcpAddr)
		remote := f.serve(t, tcpAddr, false).Contact()
		if _, raw, err := client.ProbeRetentionFor(t.Context(), remote, f.slot, f.receipt, compact, paper.ComponentBytes); !errors.Is(err, ErrDenied) || raw != nil || f.retained.Load() != 0 {
			t.Fatal("mismatched local pin reached provider")
		}
		p, raw, err := client.ProbeRetention(t.Context(), remote, f.slot, f.receipt)
		if servesCompact {
			if !errors.Is(err, ErrDenied) || p != (peer.Probe{}) || raw != nil {
				t.Fatal("legacy client accepted compact proof")
			}
		} else if err != nil || peer.VerifyRetention(p, raw, time.Now()) != nil {
			t.Fatal("legacy proof failed", err)
		}
		for _, test := range []struct {
			hash [32]byte
			size uint32
			want bool
		}{{reference, paper.ComponentBytes, !servesCompact}, {compact, paper.CompactBytes, servesCompact}} {
			p, raw, err := client.ProbeRetentionFor(t.Context(), remote, f.slot, f.receipt, test.hash, test.size)
			if test.want {
				if err != nil || peer.VerifyRetentionFor(p, raw, test.hash, test.size, time.Now()) != nil {
					t.Fatal("matching proof failed", err)
				}
			} else if !errors.Is(err, ErrDenied) || p != (peer.Probe{}) || raw != nil {
				t.Fatal("substituted proof leaked to caller", err)
			}
		}
		if f.retained.Load() != 3 {
			t.Fatal("provider did not receive all three probes")
		}
	}
}

func TestRetentionTransportAndIsolation(t *testing.T) {
	for _, test := range []struct {
		addr string
		slot uint32
	}{{tcpAddr, 2}, {quicAddr, 3}} {
		t.Run(test.addr, func(t *testing.T) {
			a, b := identity(t), identity(t)
			f := &retentionFixture{readyFixture: stageFixture(t, a, b, test.slot)}
			client := start(t, a, f.slot.Network, b, test.addr)
			server := f.serve(t, test.addr, false)
			remote := server.Contact()
			endpoint, err := ReadinessEndpoint(f.slot.Network, remote)
			if err != nil {
				t.Fatal(err)
			}
			if server.retentionProtocol() != "/bunker/offers/paper-retention/1.0.0" {
				t.Fatal("unexpected protocol")
			}
			for _, slot := range []uint32{1, 4} {
				wrong := f.slot
				wrong.Slot = slot
				if _, _, err := client.ProbeRetention(t.Context(), remote, wrong, f.receipt); !errors.Is(err, ErrDenied) {
					t.Fatal("invalid slot", err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, _, err := client.ProbeRetention(ctx, remote, f.slot, f.receipt); !errors.Is(err, context.Canceled) || client.Stats().Connections != 0 {
				t.Fatal("pre-cancelled dial")
			}
			var prior []byte
			var challenge [32]byte
			for range 2 {
				p, raw, err := client.ProbeRetention(t.Context(), remote, f.slot, f.receipt)
				if err != nil || p.Slot != f.slot || p.Endpoint != endpoint || p.Receipt != sha256.Sum256(f.receipt) || p.Challenge == challenge ||
					peer.VerifyRetention(p, raw, time.Now()) != nil || peer.VerifyRetention(p, prior, time.Now()) == nil {
					t.Fatal("invalid acknowledgement", err)
				}
				if _, err := peer.VerifyReadiness(p, raw, time.Now()); err == nil {
					t.Fatal("accepted retention for readiness")
				}
				prior, challenge = raw, p.Challenge
			}
			if _, raw, err := client.ProbeRetention(t.Context(), remote, f.slot, []byte("wrong")); err == nil || raw != nil {
				t.Fatal("substituted receipt")
			}
			if _, _, err := client.ProbeReadiness(t.Context(), remote, f.slot, f.receipt); err == nil {
				t.Fatal("retention enabled readiness")
			}
			if out, err := client.QueryPaper(t.Context(), remote, paperQuery(t, server)); err == nil || out != nil {
				t.Fatal("retention activated public queries")
			}
			if f.retained.Load() != 3 || f.calls.Load() != 0 {
				t.Fatal("unexpected service dispatch")
			}
		})
	}
}

func TestRetentionDeniedByDefaultAndHybrid(t *testing.T) {
	a, b := identity(t), identity(t)
	f := &retentionFixture{readyFixture: stageFixture(t, a, b, 2)}
	for _, change := range []func(*Config){
		func(c *Config) { c.Enabled = false },
		func(c *Config) { c.Advertiser = nil },
		func(c *Config) { c.Listen = nil; c.OutboundOnly = true },
		func(c *Config) { c.Retention = &retentionFixture{readyFixture: &readyFixture{id: a, slot: f.slot}} },
		func(c *Config) {
			wrong := f.slot
			wrong.Network = "other"
			c.Retention = &retentionFixture{readyFixture: &readyFixture{id: b, slot: wrong}}
		},
	} {
		cfg := f.config(tcpAddr)
		change(&cfg)
		if h, err := Start(t.Context(), b, cfg); !errors.Is(err, ErrConfig) {
			if h != nil {
				_ = h.Close()
			}
			t.Fatal("invalid retention service", err)
		}
	}
	client := start(t, a, "offers", b, tcpAddr)
	server := f.listen(t, tcpAddr)
	if slices.Contains(server.transport.Mux().Protocols(), server.retentionProtocol()) {
		t.Fatal("unexpected retention handler")
	}
	if _, _, err := client.ProbeRetention(t.Context(), server.Contact(), f.slot, f.receipt); err == nil {
		t.Fatal("readiness enabled retention")
	}
	local := identity(t)
	hybrid := stageFixture(t, local, local, 2)
	host := hybrid.listen(t, tcpAddr)
	if _, raw, err := host.ProbeRetention(t.Context(), host.Contact(), hybrid.slot, hybrid.receipt); !errors.Is(err, ErrDenied) || raw != nil || hybrid.calls.Load() != 0 {
		t.Fatal("hybrid produced a self receipt")
	}
}

func TestRetentionCrossProtocolAndReplay(t *testing.T) {
	a, b := identity(t), identity(t)
	f := &retentionFixture{readyFixture: stageFixture(t, a, b, 2)}
	client := start(t, a, "offers", b, tcpAddr)
	server := f.serve(t, tcpAddr, true)
	remote := server.Contact()
	endpoint, err := ReadinessEndpoint("offers", remote)
	if err != nil {
		t.Fatal(err)
	}
	var retained []byte
	for _, kind := range []string{"original", "replay", "wrong-domain", "reverse", "malformed", "self", "slot"} {
		ctx, cancel := context.WithTimeout(t.Context(), probeTimeout)
		pid := server.retentionProtocol()
		if kind == "reverse" {
			pid = server.readinessProtocol()
		}
		s, stop, err := client.openStream(ctx, remote, pid)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var nonce [32]byte
		if _, err := io.ReadFull(s, nonce[:]); err != nil {
			cancel()
			t.Fatal(err)
		}
		c := [32]byte{9}
		domain := "bunker/paper-retention/challenge/v1\x00"
		if kind == "wrong-domain" {
			domain = "bunker/paper-readiness/challenge/v1\x00"
		}
		challenge := sha256.Sum256(append(append([]byte(domain), nonce[:]...), c[:]...))
		p := peer.Probe{Slot: f.slot, Receipt: sha256.Sum256(f.receipt), Challenge: challenge, Endpoint: endpoint, IssuedMS: time.Now().UnixMilli()}
		if kind == "self" {
			p.Slot.Requester = p.Slot.Provider
		}
		if kind == "slot" {
			p.Slot.Slot = 1
		}
		raw, err := records.Canonical(map[uint64]any{1: nonce, 2: c, 3: p})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		switch kind {
		case "original":
			retained = bytes.Clone(raw)
		case "replay":
			raw = retained
		case "malformed":
			raw = append(raw, 0)
		}
		if put(s, raw) != nil || s.CloseWrite() != nil {
			cancel()
			t.Fatal("frame write")
		}
		answer, err := io.ReadAll(io.LimitReader(s, peer.MaxRetentionBytes+1))
		stop()
		_ = s.Close()
		cancel()
		if kind == "original" {
			if err != nil || peer.VerifyRetention(p, answer, time.Now()) != nil {
				t.Fatal("invalid reply", err)
			}
		} else if err == nil || len(answer) != 0 {
			t.Fatal("invalid probe", kind)
		}
	}
	if f.retained.Load() != 1 || f.calls.Load() != 0 {
		t.Fatal("wrong service reached")
	}
	if _, _, err := client.ProbeReadiness(t.Context(), remote, f.slot, f.receipt); err != nil || f.calls.Load() != 1 || f.retained.Load() != 1 {
		t.Fatal("independent readiness unavailable", err)
	}
}

func TestRetentionRejectsHostileReplies(t *testing.T) {
	a, b := identity(t), identity(t)
	f := stageFixture(t, a, b, 3)
	client := start(t, a, "offers", b, tcpAddr)
	rogue := start(t, b, "offers", a, tcpAddr)
	var calls atomic.Int32
	first := make(chan []byte, 1)
	rogue.transport.Mux().AddHandler(rogue.retentionProtocol(), func(_ protocol.ID, rw io.ReadWriteCloser) error {
		nonce := [32]byte{8}
		if err := put(rw, nonce[:]); err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(rw, maxStageRequest+1))
		var req stageRequest
		if err != nil || stageDecoder.Unmarshal(raw, &req) != nil {
			return ErrDenied
		}
		reply, err := b.SignRetention(req.Probe, time.Now())
		if err != nil {
			return err
		}
		switch calls.Add(1) {
		case 1:
			first <- reply
		case 2:
			reply = <-first
		case 3:
			reply, err = b.SignReadiness(req.Probe, []byte("p002\np003"), time.Now())
		case 4:
			reply = append(reply, 0)
		case 5:
			reply = make([]byte, peer.MaxRetentionBytes+1)
		}
		if err != nil {
			return err
		}
		return put(rw, reply)
	})
	for i := 1; i <= 5; i++ {
		p, raw, err := client.ProbeRetention(t.Context(), rogue.Contact(), f.slot, f.receipt)
		if i == 1 {
			if err != nil || peer.VerifyRetention(p, raw, time.Now()) != nil {
				t.Fatal("valid response failed", err)
			}
		} else if err == nil || p != (peer.Probe{}) || raw != nil {
			t.Fatal("invalid response", i)
		}
	}
	if calls.Load() != 5 {
		t.Fatal("missing response cases")
	}
}
