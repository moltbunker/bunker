//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"sync/atomic"
	"testing"

	provider "bunker.local/node/internal/identity/peer"
)

type replyService struct {
	id   *provider.Identity
	size atomic.Int64
}

func (s *replyService) MatchesWasm(network string, id *provider.Identity) bool {
	return network == "wasm" && id == s.id
}
func (s *replyService) WasmReady(context.Context, []byte, [32]byte) ([]byte, error) {
	return nil, ErrDenied
}
func (s *replyService) WasmQuery(context.Context, []byte, WasmRequest) ([]byte, error) {
	return bytes.Repeat([]byte{7}, int(s.size.Load())), nil
}

// A reply of up to 256 KiB crosses the network whole. The serving host
// refuses a larger one, whatever its application returned.
func TestWasmReplyUpTo256KiB(t *testing.T) {
	a, b := identity(t), identity(t)
	service := &replyService{id: b}
	server, err := Start(t.Context(), b, Config{Enabled: true, Network: "wasm", Listen: []string{tcpAddr},
		Invited: []ed25519.PublicKey{a.Public()}, Wasm: service})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	client := start(t, a, "wasm", b, tcpAddr)
	q := WasmRequest{Release: [32]byte{1}, Activation: [32]byte{2}, Route: "shift", Approval: []byte{1}}
	for _, size := range []int{64<<10 + 1, 256 << 10} {
		service.size.Store(int64(size))
		reply, err := client.QueryWasm(t.Context(), server.Contact(), q)
		if err != nil || !bytes.Equal(reply, bytes.Repeat([]byte{7}, size)) {
			t.Fatalf("reply of %d bytes: got %d, %v", size, len(reply), err)
		}
	}
	service.size.Store(256<<10 + 1)
	if reply, err := client.QueryWasm(t.Context(), server.Contact(), q); err == nil || reply != nil {
		t.Fatal("a reply over 256 KiB crossed the network")
	}
}
