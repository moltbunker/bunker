//go:build darwin || linux

package peer

import (
	"crypto/ed25519"
	"encoding/hex"
	"testing"
)

// The box of the identity seed 01..20, worked out apart from this code with
// Python's hashlib and hmac (HKDF-SHA256, no salt, info bunker/node-box/v1)
// and Go's crypto/ecdh. Owners seal to boxes that nodes signed earlier, so
// the derivation must never change.
func TestBoxFollowsTheWrittenDerivation(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	id := &Identity{state: &keyState{private: ed25519.NewKeyFromSeed(seed)}}
	signed, err := id.SignBox("wasm")
	if err != nil {
		t.Fatal(err)
	}
	box, err := VerifyBox(signed, "wasm", id.Public())
	if err != nil || hex.EncodeToString(box[:]) != "8d96822fa10e8e93af7a466df895a70b208760a556af6d94fd97fa3110ad8c66" {
		t.Fatalf("box %x: %v", box, err)
	}
}
