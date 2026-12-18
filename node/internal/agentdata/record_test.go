//go:build darwin || linux

package agentdata_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"math"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"bunker.local/node/internal/agentdata"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
	"filippo.io/edwards25519"
)

// Anyone can seal to a node's box, since the box is public. A node must
// therefore keep only the key whose public half the owner signed, even when
// a wrap opens under the right record and box.
func TestUnwrapKeepsOnlyTheSignedKey(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0o700) != nil {
		t.Fatal("profile", err)
	}
	id, err := peer.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer id.Close()
	signedBox, err := id.SignBox("wasm")
	if err != nil {
		t.Fatal(err)
	}
	box, err := peer.VerifyBox(signedBox, "wasm", id.Public())
	if err != nil {
		t.Fatal(err)
	}

	ownerPub, ownerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := agentdata.Record{Domain: agentdata.Domain, Version: 1, Network: "wasm", Owner: [32]byte(ownerPub), Agent: [32]byte{7},
		Epoch: 1, Key: [32]byte(agentKey.PublicKey().Bytes()), Holders: [][32]byte{box}, Issued: time.Now().Unix()}
	payload, err := records.Canonical(r)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := records.Seal(ownerKey, payload)
	if err != nil {
		t.Fatal(err)
	}
	got, digest, err := agentdata.Verify(signed, [32]byte(ownerPub))
	if err != nil || digest != sha256.Sum256(payload) {
		t.Fatal("record", err)
	}

	boxKey, err := ecdh.X25519().NewPublicKey(box[:])
	if err != nil {
		t.Fatal(err)
	}
	to, err := hpke.NewDHKEMPublicKey(boxKey)
	if err != nil {
		t.Fatal(err)
	}
	info := slices.Concat([]byte("bunker/agent-data/key/v1\x00"), digest[:], box[:])
	seal := func(secret []byte) []byte {
		wrap, err := hpke.Seal(to, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, secret)
		if err != nil {
			t.Fatal(err)
		}
		return wrap
	}

	held, err := agentdata.Unwrap(id, "wasm", got, digest, seal(agentKey.Bytes()))
	if err != nil || !held.Equal(agentKey) {
		t.Fatal("the signed key was not kept", err)
	}
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentdata.Unwrap(id, "wasm", got, digest, seal(other.Bytes())); err == nil {
		t.Fatal("a key the owner did not sign was kept")
	}
	if _, err := agentdata.Unwrap(id, "other", got, digest, seal(agentKey.Bytes())); err == nil {
		t.Fatal("a record of another network was taken")
	}
}

// A node refuses records the signer never makes. A record replaces another
// only by a higher epoch, or by a later time of issue in the same epoch.
func TestVerifyAndNewer(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var boxes [][32]byte
	for b := range byte(6) {
		k, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{b + 1}, 32))
		if err != nil {
			t.Fatal(err)
		}
		boxes = append(boxes, [32]byte(k.PublicKey().Bytes()))
	}
	agentKey := boxes[5]
	boxes = boxes[:5]
	slices.SortFunc(boxes, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	base := agentdata.Record{Domain: agentdata.Domain, Version: 1, Network: "wasm", Owner: [32]byte(pub), Agent: [32]byte{7},
		Epoch: 1, Key: agentKey, Holders: boxes[:2], Issued: 1_800_000_000}
	verify := func(r agentdata.Record) error {
		payload, err := records.Canonical(r)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := records.Seal(key, payload)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = agentdata.Verify(signed, [32]byte(pub))
		return err
	}
	if err := verify(base); err != nil {
		t.Fatal(err)
	}
	for name, holders := range map[string][][32]byte{
		"unsorted": {boxes[1], boxes[0]}, "repeated": {boxes[0], boxes[0]}, "five": boxes,
		"the agent's key": {agentKey}, "the owner's key": {[32]byte(pub)}, "absent": nil,
	} {
		r := base
		r.Holders = holders
		if verify(r) == nil {
			t.Errorf("holders %s accepted", name)
		}
	}
	r := base
	r.Epoch = math.MaxInt64 + 1
	if verify(r) == nil {
		t.Error("an epoch beyond int64 accepted")
	}

	later, next, other := base, base, base
	later.Issued++
	next.Epoch, next.Issued = 2, base.Issued-1
	other.Agent, other.Issued = [32]byte{8}, base.Issued+1
	if agentdata.Newer(base, base) || !agentdata.Newer(base, later) || agentdata.Newer(later, base) ||
		!agentdata.Newer(later, next) || agentdata.Newer(next, later) || agentdata.Newer(base, other) {
		t.Fatal("wrong replacement order")
	}
}

// The signer never signs these holders or agent keys. A record that carries
// one, even under the owner's real signature, is refused here as well.
func TestVerifyRefusesKeysTheSignerRefuses(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		t.Fatal(err)
	}
	agent, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	good, box := [32]byte(agent.PublicKey().Bytes()), [32]byte(holder.PublicKey().Bytes())
	alias := box
	alias[31] |= 0x80
	p := [32]byte{0xed, 31: 0x7f}
	for i := 1; i < 31; i++ {
		p[i] = 0xff
	}
	verify := func(agentKey [32]byte, holders ...[32]byte) error {
		if holders == nil {
			holders = [][32]byte{}
		}
		payload, err := records.Canonical(agentdata.Record{Domain: agentdata.Domain, Version: 1, Network: "wasm", Owner: [32]byte(pub),
			Agent: [32]byte{7}, Epoch: 1, Key: agentKey, Holders: holders, Issued: time.Now().Unix()})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := records.Seal(key, payload)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = agentdata.Verify(signed, [32]byte(pub))
		return err
	}
	if err := verify(good, box); err != nil {
		t.Fatal("a sound record was refused", err)
	}
	for name, bad := range map[string][32]byte{
		"the owner key as written":        [32]byte(pub),
		"the owner key converted":         [32]byte(point.BytesMontgomery()),
		"a point of low order":            {1},
		"zero":                            {},
		"zero written as the field prime": p,
		"a second spelling of a holder":   alias,
	} {
		if verify(good, bad) == nil {
			t.Error("took a holder that is", name)
		}
		if verify(bad) == nil {
			t.Error("took an agent key that is", name)
		}
	}
}
