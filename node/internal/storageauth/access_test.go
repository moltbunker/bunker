package storageauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"

	"bunker.local/node/internal/records"
)

func signedCertificate(t *testing.T, key ed25519.PrivateKey, c certificate) []byte {
	t.Helper()
	payload, err := records.Canonical(c)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := records.Seal(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// Independently reproduce the Rust authority's complete binary reply for
// the published 0x7f BIP39 vector. Only its digest is stored as a fixture.
func exampleReply(t *testing.T) ([]byte, certificate, ed25519.PrivateKey) {
	t.Helper()
	const words = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	kit, err := pbkdf2.Key(sha512.New, words, []byte("mnemonic"), 2048, 64)
	if err != nil {
		t.Fatal(err)
	}
	key := func(info string) []byte {
		b, err := hkdf.Key(sha512.New, kit, []byte("bunker/kit/v1"), info, 32)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	owner := ed25519.NewKeyFromSeed(key("owner"))
	agent := [32]byte(bytes.Repeat([]byte{0x11}, 32))
	scope := "bunker/storage/v1\x00wasm\x00" + string(agent[:])
	writer, data, local := key(scope+"writer"), key(scope+"data"), key(scope+"local")
	c := certificate{
		Domain: "bunker/storage-writer", Version: 1, Network: "wasm",
		Owner: [32]byte(owner.Public().(ed25519.PublicKey)), Agent: agent,
		Writer: [32]byte(ed25519.NewKeyFromSeed(writer).Public().(ed25519.PublicKey)),
		Keys:   sha256.Sum256(bytes.Join([][]byte{[]byte("bunker/storage/keys/v1\x00"), data, local}, nil)),
	}
	frame := bytes.Join([][]byte{[]byte("BSA1"), writer, data, local, signedCertificate(t, owner, c)}, nil)
	return frame, c, owner
}

func TestStorageRecoveryKitFrame(t *testing.T) {
	raw, c, _ := exampleReply(t)
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != "540fbcdc0d4905a47f3042994145a6b86085ce2a4813755b647d01cbe95bbfb7" {
		t.Fatal("reply differs from the restored kit signer")
	}
	a, err := Consume(raw, c.Owner, c.Agent)
	if err != nil || !bytes.Equal(raw, make([]byte, len(raw))) || a.Validate() != nil {
		t.Fatal("invalid parsed or uncleared reply", err)
	}
	if writer, err := Verify(a.Certificate, c.Owner, c.Agent); err != nil || writer != c.Writer {
		t.Fatal("wrong delegated key", err)
	}
	out, err := json.Marshal(a)
	if err != nil || bytes.Contains(out, []byte("Seed")) || bytes.Contains(out, []byte("Local")) || bytes.Contains(out, []byte("Data")) ||
		fmt.Sprintf("%+v %#v", a, a) != "private storage access private storage access" {
		t.Fatal("private key fields exposed")
	}
	seed, data, local := a.Seed[:], a.Data[:], a.Local[:]
	a.Clear()
	a.Clear()
	for _, key := range [][]byte{seed, data, local} {
		if !bytes.Equal(key, make([]byte, 32)) {
			t.Fatal("retained key bytes")
		}
	}
	if a.Validate() == nil || a.Certificate != nil || (*Access)(nil).Validate() == nil {
		t.Fatal("cleared access valid")
	}
}

func TestStorageRefusesMixedReplies(t *testing.T) {
	raw, c, _ := exampleReply(t)
	reject := func(b []byte, owner, agent [32]byte) {
		t.Helper()
		a, err := Consume(b, owner, agent)
		if err != ErrAccess || a != nil || !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatal("invalid frame accepted or retained")
		}
	}
	reject(nil, c.Owner, c.Agent)
	reject(bytes.Clone(raw[:100]), c.Owner, c.Agent)
	reject(bytes.Clone(raw[:len(raw)-1]), c.Owner, c.Agent)
	reject(append(bytes.Clone(raw), 0), c.Owner, c.Agent)
	reject(make([]byte, MaxReply+1), c.Owner, c.Agent)
	reject(bytes.Clone(raw), c.Writer, c.Agent)
	reject(bytes.Clone(raw), c.Owner, [32]byte{1})
	for _, at := range []int{0, 4, 36, 68, 100, len(raw) - 1} {
		b := bytes.Clone(raw)
		b[at] ^= 1
		reject(b, c.Owner, c.Agent)
	}
}

func TestStorageRefusesSignedCertificateOutsideScope(t *testing.T) {
	_, valid, key := exampleReply(t)
	for _, change := range []func(*certificate){
		func(c *certificate) { c.Domain = "bunker/agent-data" },
		func(c *certificate) { c.Version = 2 },
		func(c *certificate) { c.Network = "test" },
		func(c *certificate) { c.Owner = c.Writer },
		func(c *certificate) { c.Agent = [32]byte{} },
		func(c *certificate) { c.Writer = c.Owner },
		func(c *certificate) { c.Writer = [32]byte{} },
		func(c *certificate) { c.Keys = [32]byte{} },
	} {
		c := valid
		change(&c)
		if writer, err := Verify(signedCertificate(t, key, c), valid.Owner, valid.Agent); err != ErrAccess || writer != [32]byte{} {
			t.Fatal("invalid delegation accepted")
		}
	}
}
