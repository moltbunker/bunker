package recovery

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"bunker.local/node/internal/policy"
	"filippo.io/edwards25519"
)

func TestRecipientSeparation(t *testing.T) {
	role := func() policy.Key {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		clear(key)
		return policy.Key(pub)
	}
	r, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	recipient := [32]byte(r.PublicKey().Bytes())
	a := Authority{Domain: AuthorityDomain, Version: 1, Network: "lab", Owner: role(), Signer: role(), Audience: role(),
		Agent: policy.Digest{1}, Stream: policy.Digest{2}, Program: policy.Digest{3}, Release: policy.Digest{4}, Schema: policy.Digest{5}, Head: policy.Digest{6},
		Generation: 1, NotBefore: 1, Expires: 86401, Recipients: [][32]byte{recipient}}
	if _, err := a.Payload(); err != nil {
		t.Fatal(err)
	}
	alias := recipient
	alias[31] |= 128
	sets := [][][32]byte{nil, {{}}, {{1}}, {alias}, {recipient, recipient}, {{11}, {9}}, {{9}, {10}, {11}, {12}, {13}}}
	for _, key := range []policy.Key{a.Owner, a.Audience, a.Signer} {
		point, err := new(edwards25519.Point).SetBytes(key[:])
		if err != nil {
			t.Fatal(err)
		}
		sets = append(sets, [][32]byte{key}, [][32]byte{[32]byte(point.BytesMontgomery())})
	}
	for i, set := range sets {
		bad := a
		bad.Recipients = set
		if _, err := bad.Payload(); err == nil {
			t.Errorf("accepted invalid recipient set %d", i)
		}
	}
	for i, change := range []func(*Authority){
		func(a *Authority) { a.Signer = a.Owner },
		func(a *Authority) { a.Audience = a.Owner },
		func(a *Authority) { a.Domain = "bunker/plan-authorization" },
		func(a *Authority) { a.Version++ },
		func(a *Authority) { a.Expires++ },
		func(a *Authority) { a.Generation = 0 },
		func(a *Authority) { a.HistoricalEvent = &policy.Digest{1} },
		func(a *Authority) { a.Generation = 2; a.HistoricalEvent = &policy.Digest{} },
	} {
		bad := a
		change(&bad)
		if _, err := bad.Payload(); err == nil {
			t.Errorf("accepted invalid scope %d", i)
		}
	}
}
