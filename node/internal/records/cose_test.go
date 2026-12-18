package records

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func TestRefuseWeakPins(t *testing.T) {
	for _, key := range []ed25519.PublicKey{nil, make([]byte, 32), append([]byte{1}, make([]byte, 31)...), bytes.Repeat([]byte{255}, 32)} {
		if ValidIssuer(key) {
			t.Fatal("accepted invalid or small-order key")
		}
	}
	key := syntheticOwner()
	pub := key.Public().(ed25519.PublicKey)
	for _, payload := range [][]byte{{0xa0}, {0x01}, {0xa1, 0x01, 0x18, 0x01}, {0xa1, 0x61, 0x78, 0x01}} {
		if _, err := Seal(key, payload); err == nil {
			t.Fatal("accepted noncanonical or non-map payload")
		}
	}
	payload := []byte{0xa1, 0x01, 0x01}
	sig, err := Seal(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(sig, pub, payload) != nil || Verify(sig, pub, []byte{0xa1, 0x01, 0x02}) == nil {
		t.Fatal("record binding")
	}
}
