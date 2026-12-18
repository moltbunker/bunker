//go:build darwin || linux

package peer

import (
	"errors"
	ic "github.com/libp2p/go-libp2p/core/crypto"
	"sync"
	"testing"
)

func TestBootstrapKeyCannotBeExtractedOrReused(t *testing.T) {
	id := load(t, privateProfile(t))
	pub, err := ic.UnmarshalEd25519PublicKey(id.Public())
	must(t, err)
	id.state.bound = true
	key := &bootstrapSigner{active: id.state, public: pub}
	if raw, err := ic.MarshalPrivateKey(key); err == nil || raw != nil {
		t.Fatal("private key extraction")
	}
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			if err := id.Close(); !errors.Is(err, ErrBound) {
				t.Error("active key closed")
			}
			if _, err := key.Sign([]byte("synthetic challenge")); err != nil && !errors.Is(err, ErrTransport) {
				t.Error(err)
			}
		})
	}
	key.disable()
	group.Wait()
	if _, err := key.Sign([]byte("late request")); !errors.Is(err, ErrTransport) {
		t.Fatal("late signing allowed")
	}
	id.state.bound = false
	must(t, id.Close())
}
