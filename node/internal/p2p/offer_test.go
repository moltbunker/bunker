//go:build darwin || linux

package p2p

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

func TestEmptyOfferReset(t *testing.T) {
	remote := &network.StreamError{Remote: true}
	for _, tt := range []struct {
		n     int
		err   error
		retry bool
	}{
		{0, nil, false}, {0, io.EOF, false}, {0, io.ErrUnexpectedEOF, false},
		{0, context.DeadlineExceeded, false}, {0, context.Canceled, false},
		{1, network.ErrReset, false}, {1, remote, false}, {0, network.ErrReset, true}, {0, remote, true},
		{0, &network.StreamError{}, false},
		{0, &network.StreamError{Remote: true, ErrorCode: network.StreamRateLimited}, false},
		{0, &network.StreamError{Remote: true, ErrorCode: network.StreamGated}, false},
		{0, &network.ConnError{Remote: true}, false}, {0, &network.ConnError{}, false},
		{0, errors.Join(remote, context.DeadlineExceeded), false},
		{0, errors.Join(network.ErrReset, &network.ConnError{Remote: true}), false},
	} {
		if got := emptyOfferReset(tt.n, tt.err); got != tt.retry {
			t.Errorf("bytes=%d err=%v retry=%t", tt.n, tt.err, got)
		}
	}
}

// Synthetic platform status is local to this test. No production worker is
// certified by a successful signature or transport exchange.
func offerFixture(t *testing.T, k *peer.Identity, mode provider.Mode, ready *atomic.Bool) *provider.Advertiser {
	t.Helper()
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 4, MemoryBytes: 1 << 30, StorageBytes: 1 << 30, TrafficBytesPerSecond: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := capacity.Update(scheduler.Sample{ObservedAt: now, PowerKnown: true, SleepKnown: true, PressureKnown: true,
		FreeDiskBytes: 2 << 30, FreeMemoryBytes: 2 << 30}); err != nil {
		t.Fatal(err)
	}
	cfg := provider.Config{Network: "offers", Mode: mode,
		Terms: provider.Terms{Limits: manifest.Limits{InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20,
			FuelPerEvent: 10_000_000, WallMS: 1000, ParallelEvents: 2}, WorkerMemoryBytes: 128 << 20, RetentionSeconds: 28800},
		Runtime: func(provider.Terms) provider.RuntimeStatus {
			return provider.RuntimeStatus{Qualified: true, Isolated: true, Ready: ready.Load(), ObservedAt: now}
		}}
	a, err := provider.New(cfg, k, capacity, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSignedOfferExchangeAndModes(t *testing.T) {
	for _, transport := range []string{quicAddr, tcpAddr} {
		t.Run(transport, func(t *testing.T) {
			a, b, c := identity(t), identity(t), identity(t)
			var qualified atomic.Bool
			startMode := func(id *peer.Identity, mode provider.Mode, invite ...ed25519.PublicKey) *Host {
				t.Helper()
				cfg := Config{Enabled: true, Network: "offers", Listen: []string{transport}, Invited: invite, Advertiser: offerFixture(t, id, mode, &qualified)}
				h, err := Start(t.Context(), id, cfg)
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
			client := startMode(a, provider.Personal, b.Public(), c.Public())
			seller := startMode(b, provider.ProviderOnly, a.Public(), c.Public())
			hybrid := startMode(c, provider.Hybrid, a.Public(), b.Public())
			if slices.Contains(client.transport.Mux().Protocols(), client.offerProtocol()) {
				t.Fatal("personal serves offer protocol")
			}
			if _, err := client.QueryOffer(t.Context(), seller.Contact()); err == nil {
				t.Fatal("unready provider advertised")
			}
			qualified.Store(true)
			first, err := client.QueryOffer(t.Context(), seller.Contact())
			if err != nil || first.Offer.Requester != [32]byte(a.Public()) || first.Offer.Provider != [32]byte(b.Public()) ||
				first.Offer.Capacity.MaxJobs != 4 || first.Offer.Privacy != "public" || first.Offer.ChargeMicrounits != 0 {
				t.Fatal("invalid provider-only offer", err)
			}
			next, err := client.QueryOffer(t.Context(), seller.Contact())
			if err != nil || next.Offer.Nonce == first.Offer.Nonce {
				t.Fatal("challenge not fresh", err)
			}
			if _, err := seller.QueryOffer(t.Context(), hybrid.Contact()); !errors.Is(err, ErrDenied) {
				t.Fatal("provider-only acted as author", err)
			}
			if _, err := hybrid.QueryOffer(t.Context(), client.Contact()); err == nil {
				t.Fatal("personal advertised")
			}
			// A reverse TCP connection has an ephemeral remote source port.
			// Finish that check before testing the advertised listener itself.
			if err := client.Disconnect(c.Public()); err != nil {
				t.Fatal(err)
			}
			if _, err := client.QueryOffer(t.Context(), hybrid.Contact()); err != nil {
				t.Fatal("hybrid failed", err)
			}
			if _, err := hybrid.QueryOffer(t.Context(), seller.Contact()); err != nil {
				t.Fatal("hybrid cannot query", err)
			}
			qualified.Store(false)
			if _, err := client.QueryOffer(t.Context(), seller.Contact()); err == nil {
				t.Fatal("lost worker availability")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := client.QueryOffer(ctx, seller.Contact()); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		})
	}
}

func TestOfferPinAndReplay(t *testing.T) {
	a, b := identity(t), identity(t)
	var ready atomic.Bool
	ready.Store(true)
	ad := offerFixture(t, b, provider.ProviderOnly, &ready)
	for _, cfg := range []Config{
		{Enabled: true, Network: "offers", Listen: []string{tcpAddr}, Advertiser: ad},
		{Enabled: true, Network: "other", Listen: []string{tcpAddr}, Advertiser: ad},
		{Advertiser: ad},
	} {
		if _, err := Start(t.Context(), a, cfg); !errors.Is(err, ErrConfig) {
			t.Fatal("wrong issuer", err)
		}
	}
	client := start(t, a, "offers", b, tcpAddr)
	rogue := start(t, b, "offers", a, tcpAddr)
	retained, err := ad.Issue(t.Context(), a.Public(), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	rogue.transport.Mux().AddHandler(rogue.offerProtocol(), func(_ protocol.ID, rw io.ReadWriteCloser) error {
		if _, err := readBlock(rw); err != nil {
			return err
		}
		if attempts.Add(1)%2 == 1 {
			return put(rw, retained.Envelope)
		}
		return put(rw, make([]byte, peer.MaxOfferBytes+1))
	})
	for range 2 {
		if _, err := client.QueryOffer(t.Context(), rogue.Contact()); !errors.Is(err, provider.ErrUnavailable) {
			t.Fatal("replay or overflow", err)
		}
	}
	if attempts.Load() != 2 {
		t.Fatal("negative exchange did not exercise provider")
	}
	for range 2 {
		if _, err := client.QueryLeaseOffer(t.Context(), rogue.Contact(), func(context.Context) error {
			t.Fatal("invalid offer prompted an additional exchange")
			return ErrDenied
		}); !errors.Is(err, provider.ErrUnavailable) {
			t.Fatal("invalid response accepted by lease offer query", err)
		}
	}
}

func TestLeaseOfferRequalification(t *testing.T) {
	for _, transport := range []string{quicAddr, tcpAddr} {
		t.Run(transport, func(t *testing.T) {
			buyer, seller := identity(t), identity(t)
			client := start(t, buyer, "offers", seller, transport)
			var ready atomic.Bool
			cfg := Config{Enabled: true, Network: "offers", Listen: []string{transport}, Invited: []ed25519.PublicKey{buyer.Public()},
				Advertiser: offerFixture(t, seller, provider.ProviderOnly, &ready)}
			h, err := Start(t.Context(), seller, cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = h.Close() })
			remote := h.Contact()
			if _, err := client.QueryLeaseOffer(t.Context(), remote, nil); !errors.Is(err, ErrDenied) {
				t.Fatal("missing guard", err)
			}
			// A temporary qualification withdrawal resets the first stream.
			// The signer and both transports run normally in this test.
			checks := 0
			before := h.Stats().Rejected
			offer, err := client.QueryLeaseOffer(t.Context(), remote, func(ctx context.Context) error {
				checks++
				if len(client.calls) != 1 {
					t.Fatal("retry lost its shared call budget")
				}
				clear(remote.PublicKey)
				remote.Addrs[0] = "/ip4/127.0.0.1/tcp/1"
				ready.Store(true)
				return ctx.Err()
			})
			if err != nil || checks != 1 || h.Stats().Rejected != before+1 || offer.Offer.Provider != [32]byte(seller.Public()) ||
				offer.Offer.Requester != [32]byte(buyer.Public()) || offer.Offer.Nonce == [32]byte{} {
				t.Fatal("failed to obtain a fresh offer after local recovery", err, checks)
			}
			ready.Store(false)
			checks = 0
			before = h.Stats().Rejected
			_, err = client.QueryLeaseOffer(t.Context(), h.Contact(), func(context.Context) error {
				checks++
				return ErrDenied
			})
			if err != ErrDenied || checks != 1 || h.Stats().Rejected != before+1 {
				t.Fatal("retried despite loss of authorization", err, checks)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			before = h.Stats().Rejected
			_, err = client.QueryLeaseOffer(ctx, h.Contact(), func(context.Context) error {
				cancel()
				return nil
			})
			if err != context.Canceled || h.Stats().Rejected != before+1 || len(client.calls) != 0 {
				t.Fatal("cancellation did not prevent retry or release the slot", err)
			}
			checks = 0
			before = h.Stats().Rejected
			_, err = client.QueryLeaseOffer(t.Context(), h.Contact(), func(context.Context) error {
				checks++
				return nil
			})
			if !errors.Is(err, provider.ErrUnavailable) || checks != 3 || h.Stats().Rejected != before+4 || len(client.calls) != 0 {
				t.Fatal("unavailability exceeded the challenge budget or leaked a slot", err, checks)
			}
		})
	}
}
