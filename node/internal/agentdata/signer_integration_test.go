//go:build integration && darwin

package agentdata_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"bunker.local/node/internal/agentdata"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
)

const network = "wasm"

type signer struct {
	t      *testing.T
	bin    string
	dir    string
	vault  string
	phrase []byte
}

func newSigner(t *testing.T) *signer {
	t.Helper()
	bin, err := filepath.Abs("../../../target/debug/bunker-authority")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0o700) != nil {
		t.Fatal("private directory", err)
	}
	return &signer{t, bin, dir, filepath.Join(dir, "owner.vault"), []byte(rand.Text() + "\n")}
}

// run gives the passphrase through a private pipe, as the Mac signer does.
func (s *signer) run(ok bool, args ...string) []byte {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(s.t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.bin, args...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = s.dir, []string{}, time.Second
	cmd.Stdin = bytes.NewReader(s.phrase)
	var logs bytes.Buffer
	cmd.Stderr = &logs
	out, err := cmd.Output()
	if !ok {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 || logs.String() != "authority request denied\n" {
			s.t.Fatal("expected a plain refusal", args[0], err, logs.String())
		}
		return nil
	}
	if err != nil || logs.Len() != 0 || bytes.Contains(out, bytes.TrimSpace(s.phrase)) {
		s.t.Fatal("signer", args[0], err, logs.String())
	}
	raw, err := identity.DecodeApproval(out)
	if err != nil {
		s.t.Fatal("signer output", args[0])
	}
	return raw
}

func (s *signer) grant(ok bool, owner, agent [32]byte, epoch uint64, boxes ...[32]byte) (agentdata.Record, [32]byte, [][]byte) {
	s.t.Helper()
	raw := s.run(ok, "approve-data", s.vault, hex.EncodeToString(owner[:]), network, hex.EncodeToString(agent[:]),
		strconv.FormatUint(epoch, 10), strconv.FormatInt(time.Now().Unix(), 10), agentdata.HolderArg(boxes))
	if !ok {
		return agentdata.Record{}, [32]byte{}, nil
	}
	signed, wraps, err := agentdata.Split(raw)
	if err != nil {
		s.t.Fatal(err)
	}
	r, digest, err := agentdata.Verify(signed, owner)
	if err != nil || r.Agent != agent || r.Epoch != epoch || r.Network != network || len(wraps) != len(r.Holders) || len(wraps) != len(boxes) {
		s.t.Fatal("record", err)
	}
	// Another owner's key, a changed byte and an oversized record are refused.
	changed := bytes.Clone(signed)
	changed[len(changed)-70] ^= 1
	if _, _, err := agentdata.Verify(changed, owner); err == nil {
		s.t.Fatal("a changed record was accepted")
	}
	if _, _, err := agentdata.Verify(signed, agent); err == nil {
		s.t.Fatal("a record was accepted under another key")
	}
	return r, digest, wraps
}

type node struct {
	id  *peer.Identity
	box [32]byte
}

func newNode(t *testing.T) node {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(dir, 0o700) != nil {
		t.Fatal("profile", err)
	}
	id, err := peer.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = id.Close() })
	signed, err := id.SignBox(network)
	if err != nil {
		t.Fatal(err)
	}
	box, err := peer.VerifyBox(signed, network, id.Public())
	if err != nil {
		t.Fatal(err)
	}
	// The same box after a restart, and never under another node's key or network.
	again, err := peer.LoadExisting(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	twice, _ := again.SignBox(network)
	if b, err := peer.VerifyBox(twice, network, id.Public()); err != nil || b != box {
		t.Fatal("the box changed across a restart")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := peer.VerifyBox(signed, network, other); err == nil {
		t.Fatal("a box was accepted for another node")
	}
	if _, err := peer.VerifyBox(signed, "other", id.Public()); err == nil {
		t.Fatal("a box was accepted for another network")
	}
	return node{id, box}
}

// An agent's private data is sealed to its data key. The owner's signer
// makes that key from the kit and is the only place it exists, until the
// owner signs a record that gives it to named nodes.
func TestStoredDataOpensOnlyForItsKey(t *testing.T) {
	s := newSigner(t)
	owner := [32]byte(s.run(true, "init", s.vault))
	agent := [32]byte{7}
	sealed, _, wraps := s.grant(true, owner, agent, 1)
	if len(sealed.Holders) != 0 || len(wraps) != 0 {
		t.Fatal("a sealed record names holders")
	}
	// The same key every time, and another one for another agent or epoch.
	if again, _, _ := s.grant(true, owner, agent, 1); again.Key != sealed.Key {
		t.Fatal("the key changed")
	}
	for _, other := range []agentdata.Record{first(s.grant(true, owner, [32]byte{8}, 1)), first(s.grant(true, owner, agent, 2))} {
		if other.Key == sealed.Key {
			t.Fatal("two agents or epochs share a key")
		}
	}

	// One private revision, encrypted as the node encrypts a checkpoint.
	role := func() policy.Key {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return policy.Key(pub)
	}
	now := time.Now().Unix()
	a := recovery.Authority{Domain: recovery.AuthorityDomain, Version: 1, Network: "test-net", Owner: policy.Key(owner), Audience: role(), Signer: role(),
		Agent: policy.Digest(agent), Stream: policy.Digest{8}, Program: policy.Digest{9}, Release: policy.Digest{10}, Schema: policy.Digest{11},
		Head: policy.Digest{12}, Generation: 1, NotBefore: now - 1, Expires: now + 600, Recipients: [][32]byte{sealed.Key}}
	packet, err := a.Payload()
	if err != nil {
		t.Fatal(err)
	}
	pin := recovery.Pin{Event: policy.Digest{13}, Revision: 1, Authority: sha256.Sum256(packet), Previous: recovery.Genesis(a.Stream)}
	private := []byte("the agent's private notes " + rand.Text())
	proposal, ciphertext, err := a.Encrypt(pin, private)
	if err != nil {
		t.Fatal(err)
	}
	info, wrap, err := a.Wrapped(pin, proposal, ciphertext, sealed.Key)
	if err != nil {
		t.Fatal(err)
	}

	// A node that only stores it has every stored byte and its own keys.
	storing, trusted, outside := newNode(t), newNode(t), newNode(t)
	stored := append(bytes.Clone(proposal), ciphertext...)
	if bytes.Contains(stored, private) || bytes.Contains(stored, private[:16]) {
		t.Fatal("the stored bytes show the data")
	}
	if _, err := storing.id.OpenBoxed(info, wrap); err == nil {
		t.Fatal("a storing node opened the key")
	}
	if _, err := a.OpenKeyed(pin, proposal, ciphertext, make([]byte, 32)); err == nil {
		t.Fatal("the data opened under a guessed key")
	}

	// The owner opens it through the signer.
	open := func(ok bool, agent [32]byte, epoch string) []byte {
		return s.run(ok, "data-open", s.vault, hex.EncodeToString(owner[:]), hex.EncodeToString(agent[:]), epoch, hex.EncodeToString(info), hex.EncodeToString(wrap))
	}
	key := open(true, agent, "1")
	if plain, err := a.OpenKeyed(pin, proposal, ciphertext, key); err != nil || !bytes.Equal(plain, private) {
		t.Fatal("the owner could not open the data", err)
	}
	open(false, agent, "2")
	open(false, [32]byte{8}, "1")
	wrong := *s
	wrong.phrase = []byte(rand.Text() + "\n")
	wrong.run(false, "data-open", s.vault, hex.EncodeToString(owner[:]), hex.EncodeToString(agent[:]), "1", hex.EncodeToString(info), hex.EncodeToString(wrap))

	// The owner lets the agent open its own data on one node.
	given, digest, wraps := s.grant(true, owner, agent, 1, trusted.box)
	if given.Key != sealed.Key || given.Holder(trusted.box) != 0 || agentdata.Newer(sealed, given) != (given.Issued > sealed.Issued) {
		t.Fatal("the grant names another key or holder")
	}
	held, err := agentdata.Unwrap(trusted.id, network, given, digest, wraps[0])
	if err != nil {
		t.Fatal("the named node could not take the key", err)
	}
	sk, err := hpke.NewDHKEMPrivateKey(held)
	if err != nil {
		t.Fatal(err)
	}
	item, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, wrap)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := a.OpenKeyed(pin, proposal, ciphertext, item); err != nil || !bytes.Equal(plain, private) {
		t.Fatal("the named node could not open the data", err)
	}
	// Not for a node the record does not name, not under another record,
	// and not when the wrap carries some other key.
	for name, n := range map[string]node{"storing": storing, "outside": outside} {
		if _, err := agentdata.Unwrap(n.id, network, given, digest, wraps[0]); err == nil {
			t.Fatal(name, "node took the key")
		}
		if _, err := n.id.OpenBoxed(append(append([]byte("bunker/agent-data/key/v1\x00"), digest[:]...), trusted.box[:]...), wraps[0]); err == nil {
			t.Fatal(name, "node opened the wrap")
		}
	}
	if _, err := agentdata.Unwrap(trusted.id, network, given, sha256.Sum256(digest[:]), wraps[0]); err == nil {
		t.Fatal("the wrap opened under another record")
	}
	next, nextDigest, nextWraps := s.grant(true, owner, agent, 2, trusted.box)
	if _, err := agentdata.Unwrap(trusted.id, network, given, digest, nextWraps[0]); err == nil {
		t.Fatal("a wrap of another epoch was taken for this one")
	}
	// Taking the key back is a new epoch: the old key does not open new data.
	later, err := agentdata.Unwrap(trusted.id, network, next, nextDigest, nextWraps[0])
	if err != nil || later.Equal(held) || !agentdata.Newer(given, next) || agentdata.Newer(next, given) {
		t.Fatal("the next epoch", err)
	}

	// The signer refuses a holder that is a signing key in disguise, its own
	// agent key, a stale request and an owner it does not hold.
	s.grant(false, owner, agent, 1, sealed.Key)
	s.run(false, "approve-data", s.vault, hex.EncodeToString(owner[:]), network, hex.EncodeToString(agent[:]), "1", strconv.FormatInt(time.Now().Unix()-301, 10), "-")
	s.run(false, "approve-data", s.vault, hex.EncodeToString(agent[:]), network, hex.EncodeToString(agent[:]), "1", strconv.FormatInt(time.Now().Unix(), 10), "-")
	raw, _ := os.ReadFile(s.vault)
	if bytes.Contains(raw, held.Bytes()) {
		t.Fatal("the vault file holds the agent key")
	}
}

func first(r agentdata.Record, _ [32]byte, _ [][]byte) agentdata.Record { return r }
