//go:build darwin || linux

package p2p

import (
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
)

// A meeting point carries a few connections to each peer at a time, and a
// connection that never finishes its handshake holds one of them until the
// called peer gives up on it. Without a limit one stranger keeps asking and
// holds them all, and nobody else reaches that peer through this point.
//
// So one address may ask for a carried connection to one peer six times in
// any minute. That is fewer than the connections a point carries to a peer
// at once, so one address cannot fill them. An honest caller asks once or
// twice, then the two peers connect directly or keep the carried connection.
const (
	callsToPeer = 6
	callPairs   = 16384 // calling address and called peer pairs remembered at once
)

type callLimit struct {
	mu    sync.Mutex
	calls map[string][callsToPeer]time.Time // the last calls of a pair, oldest first
}

func (l *callLimit) AllowReserve(peer.ID, ma.Multiaddr) bool { return true }

func (l *callLimit) AllowConnect(_ peer.ID, from ma.Multiaddr, to peer.ID) bool {
	ip, err := manet.ToIP(from)
	if err != nil {
		return false
	}
	return l.allow(ip.String(), to, time.Now())
}

func (l *callLimit) allow(addr string, to peer.ID, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calls == nil {
		l.calls = make(map[string][callsToPeer]time.Time)
	}
	pair := addr + "/" + string(to)
	last, known := l.calls[pair]
	if now.Sub(last[0]) < time.Minute {
		return false
	}
	if !known && len(l.calls) >= callPairs {
		// Forget the pairs that have been quiet for a minute. If none
		// has, the table is full and a new pair has to wait.
		for k, v := range l.calls {
			if now.Sub(v[callsToPeer-1]) >= time.Minute {
				delete(l.calls, k)
			}
		}
		if len(l.calls) >= callPairs {
			return false
		}
	}
	copy(last[:], last[1:])
	last[callsToPeer-1] = now
	l.calls[pair] = last
	return true
}
