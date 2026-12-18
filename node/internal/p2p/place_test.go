//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"bunker.local/node/internal/p2p/loopback"
)

type placeEcho struct {
	asked atomic.Int64
	from  atomic.Value
}

func (s *placeEcho) Place(_ context.Context, requester []byte, op uint8, body []byte) (uint8, []byte, error) {
	s.asked.Add(1)
	s.from.Store(bytes.Clone(requester))
	return op + 1, bytes.Clone(body), nil
}

// A request about a place reaches the node's service with the key of the
// peer that sent it, and only an invited peer gets that far.
func TestPlaceRequest(t *testing.T) {
	a, b, c := identity(t), identity(t), identity(t)
	service := &placeEcho{}
	node := wasmHost(t, a, Config{Reach: loopback.Network, Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Invited: invited(b), Place: service})
	deployer := wasmHost(t, b, Config{Reach: loopback.Network, OutboundOnly: true, Invited: invited(a)})
	body := bytes.Repeat([]byte{7}, PlaceMaxBody)
	status, reply, err := deployer.Place(t.Context(), node.Contact(), 3, body)
	if err != nil || status != 4 || !bytes.Equal(reply, body) {
		t.Fatal("request", status, len(reply), err)
	}
	if from, _ := service.from.Load().([]byte); !bytes.Equal(from, b.Public()) {
		t.Fatal("the service was told another requester")
	}
	// The node did not invite this key.
	stranger := wasmHost(t, c, Config{Reach: loopback.Network, OutboundOnly: true, Invited: invited(a)})
	if _, _, err := stranger.Place(t.Context(), node.Contact(), 1, []byte("x")); err == nil {
		t.Fatal("a stranger's request was answered")
	}
	// A body over the limit and a request to a key this host did not
	// invite never leave.
	if _, _, err := deployer.Place(t.Context(), node.Contact(), 3, append(body, 0)); !errors.Is(err, ErrDenied) {
		t.Fatal("oversized request", err)
	}
	if _, _, err := deployer.Place(t.Context(), Contact{PublicKey: c.Public(), Addrs: node.Contact().Addrs}, 1, nil); !errors.Is(err, ErrDenied) {
		t.Fatal("request to an uninvited key", err)
	}
	if service.asked.Load() != 1 {
		t.Fatal("the service was asked", service.asked.Load(), "times")
	}
}

func TestPlaceSettings(t *testing.T) {
	a := identity(t)
	service, tcp := &placeEcho{}, "/ip4/127.0.0.1/tcp/0"
	for name, cfg := range map[string]Config{
		"a node with no listener":         {Enabled: true, Network: "wasm", OutboundOnly: true, Place: service},
		"a node on another network":       {Enabled: true, Network: "research", Listen: []string{tcp}, Place: service},
		"a meeting point that hosts":      {Enabled: true, Network: "wasm", Meet: true, Listen: []string{tcp}, Place: service},
		"a clone that hosts other clones": {Enabled: true, Network: "wasm", Listen: []string{tcp}, Place: service, Wasm: &echoService{id: a}},
	} {
		if _, err := Start(t.Context(), a, cfg); !errors.Is(err, ErrConfig) {
			t.Fatal("started", name, err)
		}
	}
}
