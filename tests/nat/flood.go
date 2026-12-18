package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	pbv2 "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/pb"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/proto"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/util"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
)

// flood is a stranger: one computer that nobody invited and that tries to
// keep a node or a meeting point busy for as long as it runs.
//
//	nattest flood -kind silent  -target KEY@ADDR
//	nattest flood -kind key     -target KEY@ADDR
//	nattest flood -kind carried -target KEY -through KEY@ADDR[,...]
//	nattest flood -kind seat    -through KEY@ADDR[,...]
//
// KEY is a node's public key in hex, as the daemon prints it.
// silent opens TCP connections and never says a word. key finishes the
// handshake with a new key every time and then asks for the node's identity
// check, which is the first thing an invited peer gets. carried asks a meeting point to
// carry a connection to the target and then never says a word on it. seat
// asks the meeting points for places under many keys. It prints one JSON
// line with what it got.
func flood(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("flood", flag.ExitOnError)
	kind := flags.String("kind", "", "silent, key, carried or seat")
	target := flags.String("target", "", "the node to keep busy")
	through := flags.String("through", "", "meeting points to go through")
	name := flags.String("network", "lab", "the node's network name")
	width := flags.Int("width", 32, "attempts at the same time")
	length := flags.Duration("for", 20*time.Second, "how long to keep going")
	flags.Parse(args)

	var points []peer.AddrInfo
	for _, text := range strings.Split(*through, ",") {
		if text == "" {
			continue
		}
		info, err := who(text)
		if err != nil {
			return fmt.Errorf("meeting point %q: %w", text, err)
		}
		points = append(points, info)
	}
	ctx, cancel := context.WithTimeout(ctx, *length)
	defer cancel()

	var tried, got, held atomic.Int64 // attempts, attempts let in, milliseconds they were kept
	attempt := func(worker int) error { return errors.New("unknown kind") }
	switch *kind {
	case "silent":
		info, err := who(*target)
		if err != nil || len(info.Addrs) == 0 {
			return errors.New("silent needs -target KEY@ADDR")
		}
		_, where, err := manet.DialArgs(info.Addrs[0])
		if err != nil {
			return err
		}
		attempt = func(int) error {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", where)
			if err != nil {
				return err
			}
			defer c.Close()
			start := time.Now()
			_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
			_, _ = c.Read(make([]byte, 1)) // until the node hangs up
			got.Add(1)
			held.Add(time.Since(start).Milliseconds())
			return nil
		}
	case "key":
		info, err := who(*target)
		if err != nil || len(info.Addrs) == 0 {
			return errors.New("key needs -target KEY@ADDR")
		}
		attempt = func(int) error {
			h, err := stranger()
			if err != nil {
				return err
			}
			defer h.Close()
			if err := h.Connect(ctx, info); err != nil {
				return err
			}
			// The handshake can look finished on this side a moment before
			// the node hangs up. Only a stream the node serves counts.
			s, err := h.NewStream(ctx, info.ID, protocol.ID("/bunker/"+*name+"/probe/1.0.0"))
			if err != nil {
				return err
			}
			defer s.Reset()
			_ = s.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := s.Write(make([]byte, 32)); err != nil {
				return err
			}
			if _, err := s.Read(make([]byte, 1)); err != nil {
				return err
			}
			got.Add(1) // the node answered a stranger
			return nil
		}
	case "carried":
		called, err := who(*target)
		if err != nil || len(points) == 0 {
			return errors.New("carried needs -target KEY and -through")
		}
		id := called.ID
		hosts := make([]host.Host, *width)
		for i := range hosts {
			if hosts[i], err = stranger(); err != nil {
				return err
			}
			defer hosts[i].Close()
		}
		attempt = func(worker int) error {
			start := time.Now()
			err := carry(ctx, hosts[worker], points[worker%len(points)], id)
			if err == nil {
				got.Add(1)
				held.Add(time.Since(start).Milliseconds())
			}
			return err
		}
	case "seat":
		if len(points) == 0 {
			return errors.New("seat needs -through")
		}
		attempt = func(worker int) error {
			h, err := stranger()
			if err != nil {
				return err
			}
			defer h.Close()
			if _, err := client.Reserve(ctx, h, points[worker%len(points)]); err != nil {
				return err
			}
			got.Add(1)
			<-ctx.Done() // keep the place
			return nil
		}
	}

	var wait sync.WaitGroup
	for worker := range *width {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for ctx.Err() == nil {
				tried.Add(1)
				if attempt(worker) != nil {
					// Refused. Come straight back, a little later.
					select {
					case <-ctx.Done():
					case <-time.After(50 * time.Millisecond):
					}
				}
			}
		}()
	}
	wait.Wait()
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"kind": *kind, "tried": tried.Load(), "let_in": got.Load(), "held_ms": held.Load(),
	})
}

// who reads KEY or KEY@ADDR.
func who(text string) (peer.AddrInfo, error) {
	name, at, _ := strings.Cut(text, "@")
	raw, err := hex.DecodeString(name)
	if err != nil {
		return peer.AddrInfo{}, err
	}
	public, err := crypto.UnmarshalEd25519PublicKey(raw)
	if err != nil {
		return peer.AddrInfo{}, err
	}
	info := peer.AddrInfo{}
	if info.ID, err = peer.IDFromPublicKey(public); err != nil || at == "" {
		return info, err
	}
	addr, err := ma.NewMultiaddr(at)
	info.Addrs = []ma.Multiaddr{addr}
	return info, err
}

func stranger() (host.Host, error) {
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, err
	}
	return libp2p.New(libp2p.Identity(key), libp2p.NoListenAddrs, libp2p.DisableRelay(),
		libp2p.DisableMetrics(), libp2p.DisableIdentifyAddressDiscovery())
}

// carry asks a meeting point for a connection to the target and, once the
// point says it is there, holds it without a word until someone hangs up.
func carry(ctx context.Context, h host.Host, point peer.AddrInfo, target peer.ID) error {
	if err := h.Connect(ctx, point); err != nil {
		return err
	}
	s, err := h.NewStream(network.WithAllowLimitedConn(ctx, "flood"), point.ID, circuit.ProtoIDv2Hop)
	if err != nil {
		return err
	}
	defer s.Reset()
	_ = s.SetDeadline(time.Now().Add(30 * time.Second))
	ask := &pbv2.HopMessage{Type: pbv2.HopMessage_CONNECT.Enum(), Peer: &pbv2.Peer{Id: []byte(target)}}
	if err := util.NewDelimitedWriter(s).WriteMsg(ask); err != nil {
		return err
	}
	var answer pbv2.HopMessage
	read := util.NewDelimitedReader(s, 4096)
	defer read.Close()
	if err := read.ReadMsg(&answer); err != nil {
		return err
	}
	if answer.GetStatus() != pbv2.Status_OK {
		return fmt.Errorf("the point said %s", answer.GetStatus())
	}
	_, _ = s.Read(make([]byte, 1))
	return nil
}
