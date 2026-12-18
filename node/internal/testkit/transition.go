package testkit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

// TransitionAuthority is deterministic only for a supplied disposable test
// seed so process-death tests can reuse the same public pins and grants.
type TransitionAuthority struct {
	Successor          policy.Head
	SuccessorSignature []byte
	Evaluator          *policy.Evaluator
	Sender             policy.Key
	Grants             []policy.SignedGrant
	Limits             policy.Limits
	Clock              *Clock
}

func NewTransition(t testing.TB, seed [32]byte, scope func(string, policy.Key, policy.Key) policy.Scope) TransitionAuthority {
	t.Helper()
	const now = 1800000000
	derive := func(label string) ed25519.PrivateKey {
		digest := sha256.Sum256(append(seed[:], label...))
		return ed25519.NewKeyFromSeed(digest[:])
	}
	pub := func(k ed25519.PrivateKey) policy.Key { return policy.Key(k.Public().(ed25519.PublicKey)) }
	root := derive("owner")
	defer clear(root)
	sender, recipient := pub(derive("sender")), pub(derive("recipient"))
	// Include staging and OS signature validation in this fixture deadline.
	limit := policy.Limits{InputBytes: 262144, ReplyBytes: 65536, Fuel: 10000000, WasmMemoryBytes: 64 << 20, WallMS: 5000}
	b := policy.Binding{Scope: scope("lab", pub(root), recipient), Maximum: limit, Phases: policy.Invocation}
	head := policy.Head{Network: "lab", Generation: 1, Audience: recipient, NotBefore: now - 5, Expires: now + 120, Bindings: []policy.Binding{b}}
	raw, err := head.Payload()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := records.Seal(root, raw)
	if err != nil {
		t.Fatal(err)
	}
	anchor := policy.Anchor{Network: "lab", Audience: recipient, Owner: pub(root), Head: sha256.Sum256(raw), Generation: 1}
	clock := NewClock(time.Unix(now, 0))
	e, err := policy.New(anchor, head, sig, clock)
	if err != nil {
		t.Fatal(err)
	}
	g := policy.Grant{Network: "lab", Generation: 1, Head: anchor.Head, ID: sha256.Sum256([]byte("disposable")), Issuer: anchor.Owner, Subject: sender, Audience: recipient, Permission: b, NotBefore: now, Expires: now + 60}
	raw, err = g.Payload()
	if err != nil {
		t.Fatal(err)
	}
	sig, err = records.Seal(root, raw)
	if err != nil {
		t.Fatal(err)
	}
	head.Generation++
	head.Previous = anchor.Head
	raw, err = head.Payload()
	if err != nil {
		t.Fatal(err)
	}
	successor, err := records.Seal(root, raw)
	if err != nil {
		t.Fatal(err)
	}
	return TransitionAuthority{Successor: head, SuccessorSignature: successor, Evaluator: e, Sender: sender, Grants: []policy.SignedGrant{{Grant: g, Signature: sig}}, Limits: limit, Clock: clock}
}
