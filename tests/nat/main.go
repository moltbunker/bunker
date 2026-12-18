// Command nattest checks whether two computers behind home routers can
// reach each other directly, and through a relay when they can't.
//
// It runs the stock go-libp2p host, so it measures that library's relay and
// hole punching as shipped. The Bunker node has its own transport and does
// not use this code.
//
//	nattest id    -seed NAME
//	nattest serve -seed NAME -listen IP
//	nattest wait  -seed NAME -meet ADDR[,ADDR...] [-public]
//	nattest call  -seed NAME -meet ADDR[,ADDR...] -peer ID [-public] [-at ADDR[,ADDR...]]
//	nattest flood -kind KIND ...   (a stranger that keeps a Bunker node busy, see flood.go)
//
// serve is a public computer: it relays and reports the addresses it sees.
// wait and call sit behind routers unless -public says otherwise. The first
// -meet address is the relay; the others only report the caller's public
// address back to it. call dials the -at addresses first when it has any,
// then goes through the relay. It prints one JSON line and exits 0 when an
// echo came back on any path.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/host/observedaddrs"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
)

const echo = "/bunker/nattest/echo/1"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: nattest id|serve|wait|call|flood [flags]")
		os.Exit(2)
	}
	if os.Args[1] == "flood" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := flood(ctx, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "nattest:", err)
			os.Exit(1)
		}
		return
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	seed := flags.String("seed", "", "name that fixes this computer's test identity")
	listen := flags.String("listen", "0.0.0.0", "address to listen on")
	port := flags.Int("port", 4001, "UDP and TCP port")
	meet := flags.String("meet", "", "public computers to connect to, relay first")
	target := flags.String("peer", "", "identity of the computer to call")
	observers := flags.Int("observers", observedaddrs.ActivationThresh,
		"public computers that must report the same address before it is used")
	open := flags.Bool("public", false, "this computer has a public address of its own")
	at := flags.String("at", "", "addresses to dial before trying the relay")
	patience := flags.Duration("patience", 40*time.Second, "how long call waits for a direct connection")
	flags.Parse(os.Args[2:])

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := run(ctx, os.Args[1], *seed, *listen, *port, *meet, *target, *at, *open, *observers, *patience)
	if err != nil {
		fmt.Fprintln(os.Stderr, "nattest:", err)
		os.Exit(1)
	}
}

// identity derives a key from a name. Anyone who knows the name has the
// key, so these identities are for test networks only.
func identity(seed string) (crypto.PrivKey, error) {
	if seed == "" {
		key, _, err := crypto.GenerateEd25519Key(rand.Reader)
		return key, err
	}
	sum := sha256.Sum256([]byte("nattest identity " + seed))
	return crypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(sum[:]))
}

type trace struct {
	mu     sync.Mutex
	start  time.Time
	events []map[string]any
}

func (t *trace) Trace(e *holepunch.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events = append(t.events, map[string]any{
		"ms": time.Since(t.start).Milliseconds(), "type": e.Type, "detail": e.Evt,
	})
}

func (t *trace) snapshot() []map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]map[string]any{}, t.events...)
}

func run(ctx context.Context, role, seed, listen string, port int, meet, target, at string,
	open bool, observers int, patience time.Duration) error {
	key, err := identity(seed)
	if err != nil {
		return err
	}
	if role == "id" {
		id, err := peer.IDFromPrivateKey(key)
		if err != nil {
			return err
		}
		fmt.Println(id)
		return nil
	}
	if observers < 1 {
		return errors.New("observers must be at least 1")
	}
	observedaddrs.ActivationThresh = observers

	var public []peer.AddrInfo
	for _, text := range strings.Split(meet, ",") {
		if text == "" {
			continue
		}
		info, err := peer.AddrInfoFromString(text)
		if err != nil {
			return fmt.Errorf("meet address %q: %w", text, err)
		}
		known := false
		for i := range public {
			if public[i].ID == info.ID {
				public[i].Addrs = append(public[i].Addrs, info.Addrs...)
				known = true
			}
		}
		if !known {
			public = append(public, *info)
		}
	}
	events := &trace{start: time.Now()}
	options := []libp2p.Option{
		libp2p.Identity(key),
		libp2p.ListenAddrStrings(
			fmt.Sprintf("/ip4/%s/udp/%d/quic-v1", listen, port),
			fmt.Sprintf("/ip4/%s/tcp/%d", listen, port)),
	}
	switch role {
	case "serve":
		options = append(options, libp2p.ForceReachabilityPublic(), libp2p.EnableRelayService())
	case "wait", "call":
		if len(public) == 0 {
			return errors.New("give at least one -meet address")
		}
		// A real node learns which it is by asking public computers to
		// dial it back. The test is told, to keep a run short.
		reach := libp2p.ForceReachabilityPrivate()
		if open {
			reach = libp2p.ForceReachabilityPublic()
		}
		options = append(options, reach,
			libp2p.EnableAutoRelayWithStaticRelays(public[:1]),
			libp2p.EnableHolePunching(holepunch.WithTracer(events)))
	default:
		return fmt.Errorf("unknown role %q", role)
	}
	h, err := libp2p.New(options...)
	if err != nil {
		return err
	}
	defer h.Close()
	h.SetStreamHandler(echo, func(s network.Stream) {
		defer s.Close()
		io.Copy(s, io.LimitReader(s, 64))
	})
	for _, info := range public {
		if err := h.Connect(ctx, info); err != nil {
			return fmt.Errorf("public computer %s: %w", info.ID, err)
		}
	}

	switch role {
	case "serve":
		report(map[string]any{"role": role, "id": h.ID(), "addrs": h.Addrs()})
		<-ctx.Done()
		return nil
	case "wait":
		if !open {
			if err := reserved(ctx, h); err != nil {
				return err
			}
			settle(ctx, h)
		}
		report(map[string]any{"role": role, "id": h.ID(), "addrs": h.Addrs(), "public": publicAddrs(h)})
		<-ctx.Done()
		report(map[string]any{"role": role, "events": events.snapshot()})
		return nil
	}
	id, err := peer.Decode(target)
	if err != nil {
		return fmt.Errorf("peer: %w", err)
	}
	var known []ma.Multiaddr
	for _, text := range strings.Split(at, ",") {
		if text == "" {
			continue
		}
		a, err := ma.NewMultiaddr(text)
		if err != nil {
			return fmt.Errorf("address %q: %w", text, err)
		}
		known = append(known, a)
	}
	if !open {
		settle(ctx, h)
	}
	return call(ctx, h, public[0], id, known, events, patience)
}

func report(v any) {
	line, _ := json.Marshal(v)
	fmt.Println(string(line))
}

// reserved waits until the relay holds a slot for this computer.
func reserved(ctx context.Context, h host.Host) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	for {
		for _, a := range h.Addrs() {
			if _, err := a.ValueForProtocol(ma.P_CIRCUIT); err == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return errors.New("the relay gave no slot within 20 seconds")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// publicAddrs lists the addresses that public computers agree they see
// this one at. Hole punching has nothing to offer until one exists.
func publicAddrs(h host.Host) []ma.Multiaddr {
	all, ok := h.(interface{ AllAddrs() []ma.Multiaddr })
	if !ok {
		return nil
	}
	var out []ma.Multiaddr
	for _, a := range all.AllAddrs() {
		if _, err := a.ValueForProtocol(ma.P_CIRCUIT); err != nil && manet.IsPublicAddr(a) {
			out = append(out, a)
		}
	}
	return out
}

// settle waits until this computer knows a public address of its own. A
// call that arrives earlier gets no hole punch, and go-libp2p does not try
// again later on the same relayed connection. A router that hands out a new
// port for every destination never yields an agreed address, so the wait is
// short.
func settle(ctx context.Context, h host.Host) {
	limit := time.Now().Add(6 * time.Second)
	for len(publicAddrs(h)) == 0 && time.Now().Before(limit) && ctx.Err() == nil {
		time.Sleep(100 * time.Millisecond)
	}
}

func call(ctx context.Context, h host.Host, relay peer.AddrInfo, id peer.ID, known []ma.Multiaddr,
	events *trace, patience time.Duration) error {
	result := map[string]any{"role": "call", "peer": id, "public": publicAddrs(h)}
	defer func() {
		result["events"] = events.snapshot()
		report(result)
	}()
	start := time.Now()
	if len(known) > 0 {
		dial, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := h.Connect(dial, peer.AddrInfo{ID: id, Addrs: known})
		cancel()
		if err == nil {
			return arrived(ctx, h, id, start, result)
		}
		result["dial_error"] = err.Error()
	}

	circuit, err := ma.NewMultiaddr("/p2p/" + relay.ID.String() + "/p2p-circuit")
	if err != nil {
		return err
	}
	var through []ma.Multiaddr
	for _, a := range relay.Addrs {
		through = append(through, a.Encapsulate(circuit))
	}
	start = time.Now()
	dial, cancel := context.WithTimeout(ctx, 20*time.Second)
	err = h.Connect(dial, peer.AddrInfo{ID: id, Addrs: through})
	cancel()
	if err != nil {
		result["relay_error"] = err.Error()
		return errors.New("no connection through the relay")
	}
	result["relay_ms"] = time.Since(start).Milliseconds()
	path, err := ping(network.WithAllowLimitedConn(ctx, "nattest"), h, id)
	result["relay_echo"] = err == nil
	if err != nil {
		result["relay_error"] = err.Error()
	} else {
		result["relay_path"] = path
	}

	deadline := time.Now().Add(patience)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if direct(h, id) != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	result["direct"] = direct(h, id) != nil
	if result["direct"] == true {
		return arrived(ctx, h, id, start, result)
	}
	if result["relay_echo"] != true {
		return errors.New("no echo came back on any path")
	}
	return nil
}

// arrived sends the echo over a direct connection that now exists.
func arrived(ctx context.Context, h host.Host, id peer.ID, start time.Time, result map[string]any) error {
	result["direct"] = true
	result["direct_ms"] = time.Since(start).Milliseconds()
	path, err := ping(ctx, h, id)
	result["direct_echo"] = err == nil
	if err != nil {
		result["direct_error"] = err.Error()
		if result["relay_echo"] != true {
			return errors.New("no echo came back on any path")
		}
		return nil
	}
	result["direct_path"] = path
	return nil
}

func direct(h host.Host, id peer.ID) network.Conn {
	for _, c := range h.Network().ConnsToPeer(id) {
		if !c.Stat().Limited {
			return c
		}
	}
	return nil
}

// ping sends 32 random bytes and wants them back. It returns the address
// of the connection that carried them.
func ping(ctx context.Context, h host.Host, id peer.ID) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s, err := h.NewStream(ctx, id, echo)
	if err != nil {
		return "", err
	}
	defer s.Reset()
	s.SetDeadline(time.Now().Add(10 * time.Second))
	sent := make([]byte, 32)
	rand.Read(sent)
	if _, err := s.Write(sent); err != nil {
		return "", err
	}
	got := make([]byte, len(sent))
	if _, err := io.ReadFull(s, got); err != nil {
		return "", err
	}
	if !bytes.Equal(sent, got) {
		return "", errors.New("echo did not match")
	}
	return s.Conn().RemoteMultiaddr().String(), nil
}
