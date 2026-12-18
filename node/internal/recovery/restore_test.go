package recovery_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
)

func TestOpenLink(t *testing.T) {
	owner, root := placementRole(t)
	signer, key := placementRole(t)
	audience, _ := placementRole(t)
	reader, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	event := policy.Digest{7}
	a := recovery.Authority{
		Domain: recovery.AuthorityDomain, Version: 1, Network: "lab", Owner: owner, Audience: audience, Signer: signer,
		Agent: policy.Digest{1}, Stream: policy.Digest{2}, Program: policy.Digest{3},
		Release: policy.Digest{4}, Schema: policy.Digest{5}, Head: policy.Digest{6},
		Generation: 2, NotBefore: 1, Expires: 100, Recipients: [][32]byte{[32]byte(reader.PublicKey().Bytes())},
		HistoricalEvent: &event,
	}
	anchor := policy.Anchor{Network: a.Network, Owner: owner, Audience: audience, Generation: a.Generation, Head: a.Head}
	request := func() recovery.Link {
		t.Helper()
		raw, err := a.Payload()
		if err != nil {
			t.Fatal(err)
		}
		return recovery.Link{
			Pin:      recovery.Pin{Revision: 1, Previous: recovery.Genesis(a.Stream), Event: event, Authority: sha256.Sum256(raw)},
			Approval: sealForPlacement(t, root, raw),
		}
	}
	link := request()
	body := []byte("synthetic logical record")
	proposal, box, err := a.Encrypt(link.Pin, body)
	if err != nil {
		t.Fatal(err)
	}
	link.Object = recovery.Object{Signature: sealForPlacement(t, key, proposal), Ciphertext: box}
	head := sha256.Sum256(link.Object.Signature)
	authority, draft, plain, err := recovery.OpenLink(anchor, link, head, reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	approved, err := authority.Payload()
	if err != nil || sha256.Sum256(approved) != link.Pin.Authority || !bytes.Equal(draft, proposal) || !bytes.Equal(plain, body) {
		t.Fatal("inconsistent link")
	}
	if got, err := recovery.ProposalEvent(draft); err != nil || got != event {
		t.Fatal("wrong proposal event", err)
	}
	for _, bad := range [][]byte{nil, draft[:len(draft)-1], append(bytes.Clone(draft), 0), make([]byte, recovery.MaxProposal+1)} {
		if got, err := recovery.ProposalEvent(bad); !errors.Is(err, recovery.ErrCheckpoint) || got != (policy.Digest{}) {
			t.Fatal("invalid proposal accepted")
		}
	}
	refuse := func(name string, l recovery.Link, expected policy.Digest, recipient *ecdh.PrivateKey) {
		t.Helper()
		got, d, p, err := recovery.OpenLink(anchor, l, expected, recipient)
		if !errors.Is(err, recovery.ErrCheckpoint) || d != nil || p != nil || got.Domain != "" {
			t.Errorf("%s returned unauthenticated material or wrong error", name)
		}
	}
	refuse("missing independent head", link, policy.Digest{}, reader)
	refuse("wrong signed head", link, sha256.Sum256(proposal), reader)
	refuse("wrong recipient", link, head, other)
	refuse("missing recipient", link, head, nil)
	bad := link
	bad.Object.Ciphertext = bytes.Clone(box)
	bad.Object.Ciphertext[0] ^= 1
	refuse("altered ciphertext", bad, head, reader)
	bad.Object.Ciphertext = make([]byte, recovery.MaxCiphertext+1)
	refuse("oversized ciphertext", bad, head, reader)
	bad = link
	bad.Object.Signature = sealForPlacement(t, root, proposal)
	refuse("unapproved signer", bad, sha256.Sum256(bad.Object.Signature), reader)
	// Renewing the same roles leaves the manifest unchanged, but approval
	// of a different historical event cannot authorize this revision.
	a.HistoricalEvent = &policy.Digest{8}
	bad = request()
	bad.Object = link.Object
	refuse("unrelated historical approval", bad, head, reader)
}
