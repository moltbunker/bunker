//go:build darwin || linux

package peer

import (
	"crypto/ed25519"
	"sync"

	ic "github.com/libp2p/go-libp2p/core/crypto"
	pb "github.com/libp2p/go-libp2p/core/crypto/pb"
)

// libp2p signs two ephemeral TLS certificate bindings and the local host record
// synchronously during construction. Disable signing before returning the host.
// Even if a transport retains this wrapper, it cannot export or use the key.
type bootstrapSigner struct {
	mu     sync.Mutex
	active *keyState
	public ic.PubKey
}

func (s *bootstrapSigner) Type() pb.KeyType     { return s.public.Type() }
func (s *bootstrapSigner) GetPublic() ic.PubKey { return s.public }
func (s *bootstrapSigner) Raw() ([]byte, error) { return nil, ErrTransport }
func (s *bootstrapSigner) Equals(other ic.Key) bool {
	k, ok := other.(*bootstrapSigner)
	return ok && s.public.Equals(k.public)
}

func (s *bootstrapSigner) Sign(in []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		return nil, ErrTransport
	}
	s.active.mu.Lock()
	defer s.active.mu.Unlock()
	if !s.active.bound || s.active.private == nil {
		return nil, ErrTransport
	}
	return ed25519.Sign(s.active.private, in), nil
}

func (s *bootstrapSigner) disable() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active = nil
}
