//go:build darwin || linux

package peer

import (
	"errors"
	"os"
	"testing"
	"time"

	ic "github.com/libp2p/go-libp2p/core/crypto"
	libpeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/record"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/proto"
)

func TestPlaceSignerSignsOnlyAPlace(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	id, err := LoadOrCreate(dir)
	must(t, err)
	key, err := id.PlaceSigner()
	must(t, err)
	self, err := libpeer.IDFromPublicKey(key.GetPublic())
	must(t, err)
	_, other, err := ic.GenerateEd25519Key(nil)
	must(t, err)
	guest, err := libpeer.IDFromPublicKey(other)
	must(t, err)

	// The record libp2p's relay seals, opened the way its client opens it.
	sealed, err := record.Seal(&circuit.ReservationVoucher{Relay: self, Peer: guest, Expiration: time.Now().Add(time.Hour)}, key)
	must(t, err)
	raw, err := sealed.Marshal()
	must(t, err)
	envelope, rec, err := record.ConsumeEnvelope(raw, circuit.RecordDomain)
	must(t, err)
	voucher, ok := rec.(*circuit.ReservationVoucher)
	if !ok || voucher.Relay != self || voucher.Peer != guest || !envelope.PublicKey.Equals(key.GetPublic()) {
		t.Fatal("the promise did not verify under the node's key")
	}

	for name, in := range map[string][]byte{
		"nothing":            nil,
		"other bytes":        []byte("libp2p-tls-handshake:0123456789abcdef"),
		"the prefix, cut":    placePrefix[:len(placePrefix)-1],
		"another domain":     append([]byte{byte(len("libp2p-peer-record"))}, "libp2p-peer-record\x02\x03\x01"...),
		"an oversized place": append(append([]byte(nil), placePrefix...), make([]byte, maxPlaceBytes)...),
	} {
		if sig, err := key.Sign(in); !errors.Is(err, ErrTransport) || sig != nil {
			t.Fatal("signed", name)
		}
	}
	if raw, err := key.Raw(); err == nil || raw != nil {
		t.Fatal("the key could be exported")
	}
	if _, err := ic.MarshalPrivateKey(key); err == nil {
		t.Fatal("the key could be serialized")
	}

	must(t, id.Close())
	if sig, err := key.Sign(placePrefix); !errors.Is(err, ErrTransport) || sig != nil {
		t.Fatal("signed after the identity closed")
	}
}
