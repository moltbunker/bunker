package build

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"testing"

	"bunker.local/node/internal/policy"
)

// Independently encoded by the Rust vault in its approval interoperability test.
func TestPaperApprovalWire(t *testing.T) {
	key := func(b byte) policy.Key {
		return policy.Key(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, 32)).Public().(ed25519.PublicKey))
	}
	d := func(b byte) policy.Digest { return policy.Digest(bytes.Repeat([]byte{b}, 32)) }
	destination, err := digest([]any{"bunker/build-destination", uint64(1), "research/paper-index", key(4)})
	if err != nil {
		t.Fatal(err)
	}
	binding := policy.Binding{Scope: policy.Scope{Binding: "build", Operation: policy.Build, Class: policy.Public, Resource: d(7), Destination: destination}, Phases: 7, Maximum: policy.Limits{InputBytes: 262144}}
	h := policy.Head{Network: "research", Audience: key(2), Generation: 2, Previous: d(8), NotBefore: 1800000000, Expires: 1800003600, Bindings: []policy.Binding{binding}}
	raw, err := h.Payload()
	if err != nil {
		t.Fatal(err)
	}
	head := sha256.Sum256(raw)
	g := policy.Grant{Network: h.Network, Audience: h.Audience, Head: head, Generation: 2, ID: d(9), Issuer: key(1), Subject: key(3), NotBefore: h.NotBefore, Expires: h.Expires, Permission: binding}
	grant, err := g.Payload()
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprintf("%x/%x", head, sha256.Sum256(grant))
	if got != "aa0e34e97aea7d8a8619ce5f53759e8968f7453cfc1cbd3b9a9127ff5d32049e/4787972ee0ff681544e3c23c8168ae8c40aa28c60614bd1d960ce38faa42dc34" {
		t.Fatal(got)
	}
}
