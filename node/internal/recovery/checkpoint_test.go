package recovery_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"testing"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
)

// A recipient whose key lives in another program, such as the owner's
// signer, gets its own wrap of the revision key, whatever its place.
func TestWrappedGivesEachRecipientItsOwnWrap(t *testing.T) {
	owner, _ := placementRole(t)
	signer, _ := placementRole(t)
	audience, _ := placementRole(t)
	var keys []*ecdh.PrivateKey
	for range 2 {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b *ecdh.PrivateKey) int { return bytes.Compare(a.PublicKey().Bytes(), b.PublicKey().Bytes()) })
	a := recovery.Authority{
		Domain: recovery.AuthorityDomain, Version: 1, Network: "lab", Owner: owner, Audience: audience, Signer: signer,
		Agent: policy.Digest{1}, Stream: policy.Digest{2}, Program: policy.Digest{3},
		Release: policy.Digest{4}, Schema: policy.Digest{5}, Head: policy.Digest{6},
		Generation: 1, NotBefore: 1, Expires: 100,
		Recipients: [][32]byte{[32]byte(keys[0].PublicKey().Bytes()), [32]byte(keys[1].PublicKey().Bytes())},
	}
	raw, err := a.Payload()
	if err != nil {
		t.Fatal(err)
	}
	pin := recovery.Pin{Revision: 1, Previous: recovery.Genesis(a.Stream), Event: policy.Digest{7}, Authority: sha256.Sum256(raw)}
	body := []byte("synthetic logical record")
	proposal, ciphertext, err := a.Encrypt(pin, body)
	if err != nil {
		t.Fatal(err)
	}
	for i, key := range keys {
		info, wrap, err := a.Wrapped(pin, proposal, ciphertext, a.Recipients[i])
		if err != nil {
			t.Fatal(err)
		}
		sk, err := hpke.NewDHKEMPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		revision, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, wrap)
		if err != nil {
			t.Fatal("recipient", i, "could not open its wrap", err)
		}
		plain, err := a.OpenKeyed(pin, proposal, ciphertext, revision)
		if err != nil || !bytes.Equal(plain, body) {
			t.Fatal("recipient", i, "could not open the revision", err)
		}
	}
	if _, _, err := a.Wrapped(pin, proposal, ciphertext, [32]byte{9}); err == nil {
		t.Fatal("a wrap was given to a key that is not a recipient")
	}
}
