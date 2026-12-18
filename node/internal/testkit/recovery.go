package testkit

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"testing"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/recovery"
)

// RecoveryFixture creates disposable keys for the synthetic NewTransition
// authority. Production owner signatures stay inside the Rust authority.
type RecoveryFixture struct {
	Permit   recovery.Authority
	Approval []byte
	Digest   policy.Digest
	Signer   ed25519.PrivateKey
	Readers  [2]*ecdh.PrivateKey
}

func NewRecovery(t testing.TB, seed [32]byte, anchor policy.Anchor, scope policy.Scope, agent, release, schema policy.Digest) RecoveryFixture {
	t.Helper()
	var f RecoveryFixture
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.Signer = sk
	a := recovery.Authority{Domain: recovery.AuthorityDomain, Version: 1, Network: anchor.Network, Owner: anchor.Owner, Audience: anchor.Audience,
		Signer: policy.Key(pub), Agent: agent, Release: release, Schema: schema, Program: scope.Resource, Stream: scope.Destination,
		Head: anchor.Head, Generation: anchor.Generation, NotBefore: 1800000000, Expires: 1800000040}
	for i := range f.Readers {
		f.Readers[i], err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		a.Recipients = append(a.Recipients, [32]byte(f.Readers[i].PublicKey().Bytes()))
	}
	slices.SortFunc(a.Recipients, func(i, j [32]byte) int { return bytes.Compare(i[:], j[:]) })
	f.Permit = a
	return f.Approve(t, seed, anchor)
}

func (f RecoveryFixture) Approve(t testing.TB, seed [32]byte, anchor policy.Anchor) RecoveryFixture {
	t.Helper()
	owner := sha256.Sum256(append(seed[:], "owner"...))
	root := ed25519.NewKeyFromSeed(owner[:])
	defer clear(root)
	packet, err := f.Permit.Payload()
	if err != nil {
		t.Fatal(err)
	}
	f.Digest = sha256.Sum256(packet)
	f.Approval, err = records.Seal(root, packet)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = recovery.Verify(anchor, f.Digest, f.Approval); err != nil {
		t.Fatal(err)
	}
	return f
}
