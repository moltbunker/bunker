//go:build darwin || linux

package peer

import (
	"bytes"
	"crypto/ed25519"

	ic "github.com/libp2p/go-libp2p/core/crypto"
	pb "github.com/libp2p/go-libp2p/core/crypto/pb"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/proto"
)

// A meeting point promises a peer a place by signing a small record. These
// are the bytes every such record opens with: its length-prefixed domain and
// type. Nothing else this key signs starts with them.
var placePrefix = bytes.Join([][]byte{
	{byte(len(circuit.RecordDomain))}, []byte(circuit.RecordDomain),
	{byte(len(circuit.RecordCodec))}, circuit.RecordCodec,
}, nil)

// A promise names two peers and a time. It is never large.
const maxPlaceBytes = 256

type placeSigner struct {
	state  *keyState
	public ic.PubKey
}

func (s *placeSigner) Type() pb.KeyType     { return s.public.Type() }
func (s *placeSigner) GetPublic() ic.PubKey { return s.public }
func (s *placeSigner) Raw() ([]byte, error) { return nil, ErrTransport }
func (s *placeSigner) Equals(other ic.Key) bool {
	k, ok := other.(*placeSigner)
	return ok && s.public.Equals(k.public)
}

func (s *placeSigner) Sign(in []byte) ([]byte, error) {
	if len(in) > maxPlaceBytes || !bytes.HasPrefix(in, placePrefix) {
		return nil, ErrTransport
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.private == nil {
		return nil, ErrTransport
	}
	return ed25519.Sign(s.state.private, in), nil
}

// PlaceSigner is for a meeting point's relay service, which signs the place
// it promises a peer. It signs that record and nothing else, and it cannot
// be exported. The transport itself still holds no key after start.
func (id *Identity) PlaceSigner() (ic.PrivKey, error) {
	if id == nil || id.state == nil {
		return nil, ErrTransport
	}
	public, err := ic.UnmarshalEd25519PublicKey(id.Public())
	if err != nil {
		return nil, ErrTransport
	}
	return &placeSigner{state: id.state, public: public}, nil
}
