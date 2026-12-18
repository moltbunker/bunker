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
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/records"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// Transport-only fixtures. The two opaque COSE bodies exercise framing
// and digest checks, and deliberately confer no application authority.
func listingFixture(t *testing.T) (PaperKey, PaperListing) {
	t.Helper()
	return listingFixtureVersion(t, 1)
}

func listingFixtureVersion(t *testing.T, version int) (PaperKey, PaperListing) {
	t.Helper()
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	envelope := func(size int, launch bool) ([32]byte, []byte) {
		t.Helper()
		padding := size - 512
		for range 3 {
			record := map[int]any{1: "test", 2: make([]byte, padding)}
			body, err := records.Canonical(record)
			if err != nil {
				t.Fatal(err)
			}
			pin := sha256.Sum256(body)
			if launch {
				body, err = records.Canonical(map[int]any{1: "bunker/paper-launch-approval", 2: version, 3: record, 4: pin, 5: [32]byte{7}})
				if err != nil {
					t.Fatal(err)
				}
			}
			raw, err := records.Seal(owner, body)
			if err != nil {
				t.Fatal(err)
			}
			if len(raw) == size {
				return pin, raw
			}
			padding += size - len(raw)
		}
		t.Fatal("unable to fill COSE envelope")
		return [32]byte{}, nil
	}
	var k PaperKey
	var l PaperListing
	k.Agent, k.Generation = [32]byte{123}, 1<<53+1
	k.Release, l.Release = envelope(8320, false)
	k.Activation, l.Activation = envelope(4096, true)
	l.Contacts = []Contact{
		{identity(t).Public(), []string{"/ip4/127.0.0.1/tcp/65535"}},
		{identity(t).Public(), []string{"/ip4/127.0.0.1/udp/1/quic-v1"}},
		{identity(t).Public(), []string{"/ip4/127.0.0.1/tcp/1", "/ip4/127.0.0.1/udp/65535/quic-v1"}},
	}
	if version == 2 {
		l.Contacts = append(l.Contacts, Contact{identity(t).Public(), []string{"/ip4/127.0.0.1/tcp/2", "/ip4/127.0.0.1/udp/2/quic-v1"}})
	}
	return k, l
}

type testDirectory struct {
	network string
	id      *peer.Identity
	lookup  func(context.Context, []byte, PaperKey) (PaperListing, error)
}

func (d testDirectory) MatchesDirectory(network string, id *peer.Identity) bool {
	return network == d.network && id == d.id
}
func (d testDirectory) LookupPaper(ctx context.Context, requester []byte, key PaperKey) (PaperListing, error) {
	return d.lookup(ctx, requester, key)
}

func directoryPair(t *testing.T, addr string, lookup func(context.Context, []byte, PaperKey) (PaperListing, error)) (*Host, *Host) {
	t.Helper()
	a, b := identity(t), identity(t)
	client, err := Start(t.Context(), a, Config{
		Enabled: true, Network: "offers", OutboundOnly: true, Invited: []ed25519.PublicKey{b.Public()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	server, err := Start(t.Context(), b, Config{
		Enabled: true, Network: "offers", Invited: []ed25519.PublicKey{a.Public()}, Listen: []string{addr},
		Advertiser: offerFixture(t, b, provider.ProviderOnly, &atomic.Bool{}),
		Paper: testPaperService{"offers", b, func(context.Context, []byte, PaperRequest) ([]byte, error) {
			t.Error("directory lookup invoked the guest")
			return nil, ErrDenied
		}},
		Directory: testDirectory{"offers", b, lookup},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return client, server
}

func TestDirectoryExchange(t *testing.T) {
	for name, addr := range map[string]string{"quic": quicAddr, "tcp": tcpAddr} {
		t.Run(name, func(t *testing.T) {
			key, listing := listingFixture(t)
			seen := make(chan []byte, 2)
			client, server := directoryPair(t, addr, func(ctx context.Context, caller []byte, got PaperKey) (PaperListing, error) {
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > probeTimeout || got != key {
					return listing, errors.New("private provider error")
				}
				seen <- caller
				return listing, nil
			})
			if server.directoryProtocol() != "/bunker/offers/paper-directory/1.0.0" || MaxListingExchange != 12824 ||
				binary.Size(listingRequest{}) != 232 || binary.Size(listingHeader{}) != 144 {
				t.Fatal("wire drift")
			}
			for range 2 {
				got, err := client.LookupPaper(t.Context(), server.Contact(), key)
				if err != nil || !reflect.DeepEqual(got, listing) || !bytes.Equal(<-seen, client.Contact().PublicKey) {
					t.Fatal("changed listing or requester", err)
				}
				clear(got.Release)
				clear(got.Activation)
				clear(got.Contacts[0].PublicKey)
				got.Contacts[0].Addrs[0] = ""
			}
			stale := key
			stale.Generation--
			if got, err := client.LookupPaper(t.Context(), server.Contact(), stale); err != ErrDenied || !reflect.DeepEqual(got, PaperListing{}) {
				t.Fatal("leaked failed service result", err)
			}
			if _, err := client.LookupPaper(t.Context(), listing.Contacts[0], key); err != ErrDenied || client.Stats().Connections != 1 || server.Stats().Received != 0 {
				t.Fatal("listing altered invitations or reached other protocols", err)
			}
		})
	}
}

func TestDirectoryCheckedAuthorization(t *testing.T) {
	key, listing := listingFixture(t)
	var checks atomic.Int32
	client, server := directoryPair(t, tcpAddr, func(_ context.Context, _ []byte, got PaperKey) (PaperListing, error) {
		if got != key || checks.Load() != 1 {
			return PaperListing{}, ErrDenied
		}
		return listing, nil
	})
	if got, err := client.LookupPaperChecked(t.Context(), server.Contact(), key, nil); err != ErrDenied ||
		!reflect.DeepEqual(got, PaperListing{}) || client.Stats().Connections != 0 {
		t.Fatal("missing policy did not fail before dial", err)
	}
	authorize := func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > probeTimeout {
			return ErrDenied
		}
		checks.Add(1)
		return ctx.Err()
	}
	got, err := client.LookupPaperChecked(t.Context(), server.Contact(), key, authorize)
	if err != nil || checks.Load() != 1 || !reflect.DeepEqual(got, listing) {
		t.Fatal("authorized lookup did not return the expected listing", err)
	}
}

func TestDirectoryCheckedDenialBeforeIdentifiers(t *testing.T) {
	key, _ := listingFixture(t)
	for transport, addr := range map[string]string{"quic": quicAddr, "tcp": tcpAddr} {
		for _, scenario := range []string{"revoked", "cancel-before-nonce", "cancel-at-check", "bad-nonce"} {
			t.Run(transport+"/"+scenario, func(t *testing.T) {
				client, remote := pair(t, addr)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var negotiating atomic.Bool
				received := make(chan int, 1)
				remote.transport.Mux().AddHandler(remote.directoryProtocol(), func(_ protocol.ID, rw io.ReadWriteCloser) error {
					negotiating.Store(true)
					if scenario == "cancel-before-nonce" {
						cancel()
					} else {
						var nonce [32]byte
						if scenario != "bad-nonce" {
							nonce[0] = 9
						}
						if err := put(rw, nonce[:]); err != nil {
							return err
						}
					}
					var first [1]byte
					n, _ := rw.Read(first[:])
					received <- n
					return ErrDenied
				})
				checks := 0
				authorize := func(check context.Context) error {
					checks++
					if !negotiating.Load() || check.Err() != nil {
						t.Error("authorization outside live post-challenge window")
					}
					if scenario == "cancel-at-check" {
						cancel()
						return nil
					}
					return errors.New("private policy failure")
				}
				got, err := client.LookupPaperChecked(ctx, remote.Contact(), key, authorize)
				want, count := ErrDenied, 1
				switch scenario {
				case "cancel-before-nonce":
					want, count = context.Canceled, 0
				case "cancel-at-check":
					want = context.Canceled
				case "bad-nonce":
					count = 0
				}
				if err != want || checks != count || !reflect.DeepEqual(got, PaperListing{}) || len(client.calls) != 0 {
					t.Fatal("unexpected refusal, authorization count or leaked slot", err, checks)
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

func TestDirectoryOptInAndScope(t *testing.T) {
	a, b := identity(t), identity(t)
	d := testDirectory{"offers", b, nil}
	base := Config{Enabled: true, Network: "offers", Listen: []string{tcpAddr}, Paper: testPaperService{"offers", b, nil}, Directory: d,
		Advertiser: offerFixture(t, b, provider.ProviderOnly, &atomic.Bool{})}
	for _, mutate := range []func(*Config){
		func(c *Config) { *c = Config{Directory: d} },
		func(c *Config) { c.Paper = nil },
		func(c *Config) { c.Paper = testPaperService{"offers", a, nil} },
		func(c *Config) { c.Directory = testDirectory{"other", b, nil} },
		func(c *Config) { c.Directory = testDirectory{"offers", a, nil} },
		func(c *Config) { c.Advertiser = nil },
		func(c *Config) { c.Advertiser = offerFixture(t, b, provider.Personal, &atomic.Bool{}) },
		func(c *Config) { c.Listen = nil; c.OutboundOnly = true },
	} {
		cfg := base
		mutate(&cfg)
		if h, err := Start(t.Context(), b, cfg); err != ErrConfig {
			if h != nil {
				_ = h.Close()
			}
			t.Fatal("enabled invalid directory", err)
		}
	}
	key, _ := listingFixture(t)
	if _, err := (&Host{}).LookupPaper(t.Context(), Contact{}, key); err != ErrDisabled {
		t.Fatal(err)
	}
	p, q := paperPair(t, func(context.Context, []byte, PaperRequest) ([]byte, error) {
		t.Error("wrong protocol handler")
		return nil, ErrDenied
	}, tcpAddr)
	if slices.Contains(q.transport.Mux().Protocols(), q.directoryProtocol()) {
		t.Fatal("implicit directory")
	}
	if _, err := p.LookupPaper(t.Context(), q.Contact(), key); err == nil {
		t.Fatal("queried disabled directory")
	}
	var calls atomic.Int32
	client, server := directoryPair(t, tcpAddr, func(context.Context, []byte, PaperKey) (PaperListing, error) {
		calls.Add(1)
		return PaperListing{}, ErrDenied
	})
	for _, mutate := range []func(*PaperKey){
		func(k *PaperKey) { k.Agent = [32]byte{} },
		func(k *PaperKey) { k.Release = [32]byte{} },
		func(k *PaperKey) { k.Activation = [32]byte{} },
		func(k *PaperKey) { k.Release = k.Activation },
		func(k *PaperKey) { k.Generation = 0 },
		func(k *PaperKey) { k.Generation = math.MaxUint64 },
	} {
		bad := key
		mutate(&bad)
		if _, err := client.LookupPaper(t.Context(), server.Contact(), bad); err != ErrDenied {
			t.Fatal(err)
		}
	}
	external := server.Contact()
	external.Addrs = []string{"/ip4/192.0.2.1/tcp/1"}
	if ValidateContact(external) == nil {
		t.Fatal("non-loopback contact accepted")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.LookupPaper(canceled, server.Contact(), key); !errors.Is(err, context.Canceled) || client.Stats().Connections > 0 {
		t.Fatal("dialed on local refusal", err)
	}
	other := start(t, a, "offers", server.identity, tcpAddr)
	if _, err := other.LookupPaper(t.Context(), server.Contact(), key); err == nil {
		t.Fatal("uninvited requester")
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	wrongNetwork := start(t, client.identity, "another", server.identity, tcpAddr)
	if _, err := wrongNetwork.LookupPaper(t.Context(), server.Contact(), key); err == nil {
		t.Fatal("wrong network")
	}
	if calls.Load() != 0 {
		t.Fatal("disallowed requester reached handler")
	}
}

func TestDirectoryWire(t *testing.T) {
	key, listing := listingFixture(t)
	binding := [32]byte{9}
	frame, err := encodeListing(key, binding, listing)
	if err != nil || len(frame)+32+listingRequestSize != MaxListingExchange {
		t.Fatal("size", len(frame), err)
	}
	if got, err := readListing(bytes.NewReader(frame), key, binding); err != nil || !reflect.DeepEqual(got, listing) {
		t.Fatal(err)
	}
	reject := func(raw []byte, k PaperKey) {
		t.Helper()
		got, err := readListing(bytes.NewReader(raw), k, binding)
		if err != ErrDenied || !reflect.DeepEqual(got, PaperListing{}) {
			t.Fatal("invalid reply", len(raw), err)
		}
	}
	for _, n := range []int{0, 31, 34, 143, 144, 144 + 8320, len(frame) - 1} {
		reject(frame[:n], key)
	}
	reject(append(bytes.Clone(frame), 0), key)
	for _, mutate := range []func([]byte){
		func(f []byte) { f[0] ^= 1 },
		func(f []byte) { binary.BigEndian.PutUint16(f[32:], 8321) },
		func(f []byte) { binary.BigEndian.PutUint16(f[34:], 4097) },
		func(f []byte) { clear(f[32:34]) },
		func(f []byte) { clear(f[34:36]) },
		func(f []byte) { clear(f[36:68]) },
		func(f []byte) { clear(f[68:72]) },
		func(f []byte) { copy(f[72:104], f[36:68]) },
		func(f []byte) { copy(f[104:106], f[68:70]) },
		func(f []byte) { copy(f[142:144], f[106:108]) },
		func(f []byte) { f[144] ^= 1 },
		func(f []byte) { f[144+4] ^= 1 },
		func(f []byte) { f[144+33] ^= 1 },
		func(f []byte) { f[144+8320] ^= 1 },
		func(f []byte) { f[144+8320+4] ^= 1 },
		func(f []byte) { f[144+8320+99] ^= 1 },
	} {
		bad := bytes.Clone(frame)
		mutate(bad)
		reject(bad, key)
	}
	for _, mutate := range []func(*PaperKey){
		func(k *PaperKey) { k.Release = sha256.Sum256(listing.Release) },
		func(k *PaperKey) { k.Activation = sha256.Sum256(listing.Activation) },
		func(k *PaperKey) { k.Activation = sha256.Sum256(listingEnvelope(listing.Activation, 4096)) },
	} {
		bad := key
		mutate(&bad)
		reject(frame, bad)
	}
	for _, mutate := range []func(*PaperListing){
		func(l *PaperListing) { l.Contacts = nil },
		func(l *PaperListing) { l.Contacts = append(l.Contacts, l.Contacts[1]) },
		func(l *PaperListing) { l.Contacts[0] = l.Contacts[2] },
		func(l *PaperListing) { l.Contacts[0].PublicKey = []byte{1} },
		func(l *PaperListing) { l.Contacts[0].Addrs = l.Contacts[1].Addrs },
		func(l *PaperListing) { l.Contacts[0].Addrs = []string{"/ip4/192.0.2.1/tcp/1"} },
		func(l *PaperListing) { l.Contacts[0].Addrs = []string{"/dns/example.invalid/tcp/1"} },
		func(l *PaperListing) { l.Contacts[0].Addrs = []string{tcpAddr} },
		func(l *PaperListing) { l.Contacts[0].Addrs = []string{"/ip4/127.0.0.1/tcp/10/p2p-circuit"} },
		func(l *PaperListing) { l.Release = nil },
		func(l *PaperListing) { l.Release = make([]byte, 8321) },
		func(l *PaperListing) { l.Activation = make([]byte, 4097) },
	} {
		bad := listing
		bad.Contacts = slices.Clone(listing.Contacts)
		mutate(&bad)
		if _, err := encodeListing(key, binding, bad); err != ErrDenied {
			t.Fatal("unsafe provider response", err)
		}
	}
}

func TestDirectoryWireStandby(t *testing.T) {
	key, listing := listingFixtureVersion(t, 2)
	binding := [32]byte{23}
	frame, err := encodeListing(key, binding, listing)
	if err != nil || len(frame)+32+listingRequestSize != MaxStandbyListingExchange || MaxStandbyListingExchange != 12860 ||
		binary.BigEndian.Uint16(frame[32:]) != standbyFlag|8320 {
		t.Fatal("wrong standby format", len(frame), err)
	}
	if got, err := readListing(bytes.NewReader(frame), key, binding); err != nil || !reflect.DeepEqual(got, listing) {
		t.Fatal("standby round trip", err)
	}
	reject := func(raw []byte, k PaperKey) {
		t.Helper()
		if got, err := readListing(bytes.NewReader(raw), k, binding); err != ErrDenied || !reflect.DeepEqual(got, PaperListing{}) {
			t.Fatal("invalid standby frame", err)
		}
	}
	for _, n := range []int{144, 179, 180, len(frame) - 1} {
		reject(frame[:n], key)
	}
	reject(append(bytes.Clone(frame), 0), key)
	for _, damage := range []func([]byte){
		func(f []byte) { binary.BigEndian.PutUint16(f[32:], standbyFlag|8321) },
		func(f []byte) { binary.BigEndian.PutUint16(f[32:], standbyFlag) },
		func(f []byte) { clear(f[144:176]) },
		func(f []byte) { copy(f[144:176], f[36:68]) },
		func(f []byte) { clear(f[176:180]) },
		func(f []byte) { copy(f[176:178], f[68:70]) },
		func(f []byte) { copy(f[178:180], f[106:108]) },
	} {
		bad := bytes.Clone(frame)
		damage(bad)
		reject(bad, key)
	}
	// A length flag and a fourth distinct listener cannot upgrade a
	// three-member approval. Neither may a valid fourth listener be hidden.
	legacyKey, legacy := listingFixture(t)
	old, err := encodeListing(legacyKey, binding, legacy)
	if err != nil {
		t.Fatal(err)
	}
	reject(append(bytes.Clone(frame[:180]), old[144:]...), legacyKey)
	reject(append(bytes.Clone(old[:144]), frame[180:]...), key)
	legacy.Contacts = listing.Contacts
	listing.Contacts = listing.Contacts[:3]
	if _, err := encodeListing(legacyKey, binding, legacy); err != ErrDenied {
		t.Fatal("extra listener on v1")
	}
	if _, err := encodeListing(key, binding, listing); err != ErrDenied {
		t.Fatal("missing listener on v2")
	}
}

func TestDirectoryStandbyExchange(t *testing.T) {
	for _, addr := range []string{tcpAddr, quicAddr} {
		key, listing := listingFixtureVersion(t, 2)
		client, server := directoryPair(t, addr, func(context.Context, []byte, PaperKey) (PaperListing, error) {
			return listing, nil
		})
		if got, err := client.LookupPaper(t.Context(), server.Contact(), key); err != ErrDenied || !reflect.DeepEqual(got, PaperListing{}) {
			t.Fatal("legacy lookup accepted standby", err)
		}
		got, err := client.LookupScheduledPaperChecked(t.Context(), server.Contact(), key, func(ctx context.Context) error { return ctx.Err() })
		if err != nil || !reflect.DeepEqual(got, listing) {
			t.Fatal("scheduled lookup", err)
		}
	}
}

func TestDirectoryApprovalDigest(t *testing.T) {
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	key, l := listingFixture(t)
	schedule := map[int]any{1: "bunker/paper-activation", 10: []any{map[int]any{1: map[int]any{13: map[int]any{1: 1}}}}}
	body, err := records.Canonical(schedule)
	if err != nil {
		t.Fatal(err)
	}
	key.Activation = sha256.Sum256(body)
	for i, mutate := range []func(map[int]any){
		func(m map[int]any) {},
		func(m map[int]any) { m[5] = [32]byte{8} },
		func(m map[int]any) { m[1] = "bunker/paper-activation" },
		func(m map[int]any) { m[2] = 2 },
		func(m map[int]any) { m[3] = body },
		func(m map[int]any) { m[3] = map[int]any{1: "changed"} },
		func(m map[int]any) { m[4] = [32]byte{3} },
		func(m map[int]any) { m[5] = [32]byte{} },
		func(m map[int]any) { m[6] = 1 },
		func(m map[int]any) { delete(m, 4) },
	} {
		wrapper := map[int]any{1: "bunker/paper-launch-approval", 2: 1, 3: schedule, 4: key.Activation, 5: [32]byte{9}}
		mutate(wrapper)
		raw, err := records.Canonical(wrapper)
		if err != nil {
			t.Fatal(err)
		}
		l.Activation, err = records.Seal(owner, raw)
		if err != nil || l.matches(key) != (i < 2) {
			t.Fatal("launch wrapper", i, err)
		}
	}
	l.Activation, err = records.Seal(owner, body)
	if err != nil || l.matches(key) {
		t.Fatal("accepted bare schedule", err)
	}
}

func TestDirectoryRequestChecks(t *testing.T) {
	key, listing := listingFixture(t)
	var calls atomic.Int32
	a, b := directoryPair(t, tcpAddr, func(context.Context, []byte, PaperKey) (PaperListing, error) { calls.Add(1); return listing, nil })
	var old [32]byte
	for _, kind := range []string{"valid", "replay", "client", "same", "requester", "provider", "agent", "release", "activation", "generation", "short", "long"} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*probeTimeout)
		s, stop, err := a.openStream(ctx, b.Contact(), a.directoryProtocol())
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		var nonce [32]byte
		if _, err := io.ReadFull(s, nonce[:]); err != nil || nonce == old {
			cancel()
			t.Fatal("challenge", err)
		}
		buf := make([]byte, 232)
		copy(buf, nonce[:])
		buf[32] = 11
		copy(buf[64:], a.Contact().PublicKey)
		copy(buf[96:], b.Contact().PublicKey)
		copy(buf[128:], key.Agent[:])
		copy(buf[160:], key.Release[:])
		copy(buf[192:], key.Activation[:])
		binary.BigEndian.PutUint64(buf[224:], key.Generation)
		switch kind {
		case "valid":
			old = nonce
		case "replay":
			copy(buf, old[:])
		case "same":
			copy(buf[32:], nonce[:])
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
		case "generation":
			clear(buf[224:])
		case "short":
			buf = buf[:231]
		case "long":
			buf = append(buf, 1)
		}
		if put(s, buf) != nil || s.CloseWrite() != nil {
			cancel()
			t.Fatal("write", kind)
		}
		raw, err := io.ReadAll(io.LimitReader(s, MaxListingExchange))
		stop()
		_ = s.Close()
		cancel()
		if kind == "valid" {
			expected := sha256.Sum256(append([]byte("/bunker/offers/paper-directory/1.0.0\x00reply\x00tcp\x00"), buf...))
			if err != nil || len(raw) != 12560 || !bytes.Equal(raw[:32], expected[:]) {
				t.Fatal("reply binding", err)
			}
		} else if len(raw) > 0 || err == nil {
			t.Fatal("accepted invalid request", kind)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("invalid request reached directory")
	}
}

func TestDirectoryRejectsReplayedOrIncompleteReplies(t *testing.T) {
	key, listing := listingFixture(t)
	client, rogue := pair(t, tcpAddr)
	var calls atomic.Int32
	first := make(chan []byte, 1)
	wrote, finish := make(chan struct{}), make(chan struct{})
	defer close(finish)
	rogue.transport.Mux().AddHandler(rogue.directoryProtocol(), func(pid protocol.ID, rw io.ReadWriteCloser) error {
		nonce := [32]byte{6}
		if put(rw, nonce[:]) != nil {
			return ErrDenied
		}
		raw, err := paperBody(rw, 232, 232)
		if err != nil {
			return ErrDenied
		}
		n := calls.Add(1)
		transport := "tcp"
		switch n {
		case 3:
			raw[224] ^= 1
		case 4:
			raw[96] ^= 1
		case 5:
			pid = "/bunker/other/paper-directory/1.0.0"
		case 6:
			transport = "quic-v1"
		}
		frame, err := encodeListing(key, listingBinding(pid, transport, raw), listing)
		if err != nil {
			return err
		}
		switch n {
		case 1:
			first <- frame
		case 2:
			frame = <-first
		case 7:
			frame = append(frame, 0)
		case 8:
			frame = frame[:len(frame)-1]
		case 9:
			if put(rw, frame) != nil {
				return ErrDenied
			}
			close(wrote)
			<-finish
			return nil
		}
		return put(rw, frame)
	})
	for i := 1; i <= 8; i++ {
		got, err := client.LookupPaper(t.Context(), rogue.Contact(), key)
		if i == 1 {
			if err != nil || !reflect.DeepEqual(got, listing) {
				t.Fatal(err)
			}
		} else if err != ErrDenied || !reflect.DeepEqual(got, PaperListing{}) {
			t.Fatal("invalid reply", i, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := client.LookupPaper(ctx, rogue.Contact(), key); result <- err }()
	select {
	case <-wrote:
	case <-time.After(probeTimeout):
		t.Fatal("missing response")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("accepted without FIN", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation ignored")
	}
}

func TestDirectoryConcurrencyAndCancellation(t *testing.T) {
	const count = 4
	key, listing := listingFixture(t)
	entered, done := make(chan struct{}, count), make(chan struct{}, count)
	client, server := directoryPair(t, quicAddr, func(ctx context.Context, _ []byte, _ PaperKey) (PaperListing, error) {
		select {
		case entered <- struct{}{}:
		case <-ctx.Done():
			return PaperListing{}, ctx.Err()
		}
		<-ctx.Done()
		done <- struct{}{}
		return listing, nil
	})
	remote := server.Contact()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	results := make(chan error, count)
	for range count {
		go func() {
			out, err := client.LookupPaper(ctx, remote, key)
			if !reflect.DeepEqual(out, PaperListing{}) {
				err = errors.New("data returned on cancellation")
			}
			results <- err
		}()
	}
	for range count {
		select {
		case <-entered:
		case <-time.After(probeTimeout):
			t.Fatal("missing lookup")
		}
	}
	short, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if _, err := client.LookupPaper(short, remote, key); err == nil || short.Err() != nil || len(entered) != 0 {
		t.Fatal("lookup capacity exceeded", err)
	}
	if _, err := client.Probe(t.Context(), remote); err != nil {
		t.Fatal("directory blocked probe", err)
	}
	cancel()
	for range count {
		select {
		case err := <-results:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("ignored caller cancellation")
		}
	}
	if len(client.calls) != 0 {
		t.Fatal("outgoing lookup slot leaked")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	for range count {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("provider shutdown ignored")
		}
	}
}

func TestDirectoryDeadlines(t *testing.T) {
	key, listing := listingFixture(t)
	done := make(chan error, 1)
	a, b := directoryPair(t, tcpAddr, func(ctx context.Context, _ []byte, _ PaperKey) (PaperListing, error) {
		<-ctx.Done()
		done <- ctx.Err()
		return listing, nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	s, stop, err := a.openStream(ctx, b.Contact(), a.directoryProtocol())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	defer s.Close()
	var nonce [32]byte
	if _, err := io.ReadFull(s, nonce[:]); err != nil {
		t.Fatal(err)
	}
	// Hold this stream idle. A concurrent lookup stalls inside the service.
	// Neither the input reader nor the callback can extend the deadline.
	if got, err := a.LookupPaper(ctx, b.Contact(), key); err == nil || !reflect.DeepEqual(got, PaperListing{}) {
		t.Fatal("expired callback output", err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("provider deadline not propagated")
	}
	if n, err := s.Read(nonce[:]); err == nil || n != 0 || ctx.Err() != nil {
		t.Fatal("idle input frame", err)
	}
}
