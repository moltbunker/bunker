package recovery

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"math"
	"slices"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"golang.org/x/crypto/chacha20poly1305"
)

func (a Authority) header(p Pin) (header, error) {
	raw, err := a.Payload()
	if err != nil || sha256.Sum256(raw) != p.Authority || p.Event == (policy.Digest{}) ||
		a.HistoricalEvent != nil && *a.HistoricalEvent != p.Event ||
		p.Revision == 0 || p.Revision >= math.MaxInt64 || p.Previous == (policy.Digest{}) ||
		(p.Revision == 1) != (p.Previous == Genesis(a.Stream)) {
		return header{}, ErrCheckpoint
	}
	// The immutable proposal binds every access role and recipient. The
	// exact owner approval is pinned and verified separately on each use.
	// Renewing the same roles cannot mutate a frozen ciphertext.
	scope, err := records.Canonical(map[int]any{
		1: "bunker/checkpoint-scope", 2: 1, 3: a.Network, 4: a.Owner, 5: a.Audience, 6: a.Signer,
		7: a.Agent, 8: a.Stream, 9: a.Program, 10: a.Release, 11: a.Schema, 16: a.Recipients,
	})
	if err != nil {
		return header{}, ErrCheckpoint
	}
	return header{"bunker/checkpoint", 1, sha256.Sum256(scope), a.Stream, p.Revision, p.Previous, p.Event, a.Release, a.Schema, a.Signer}, nil
}

func wrapInfo(ad []byte, digest policy.Digest, recipient [32]byte) []byte {
	h := sha256.New()
	h.Write([]byte("bunker/checkpoint/key/x25519-hkdf-sha256-chacha20poly1305/v1\x00"))
	h.Write(ad)
	h.Write(digest[:])
	h.Write(recipient[:])
	return h.Sum(nil)
}

// Encrypt uses one new data key per revision and independent encapsulations
// in the exact order of the owner's approved recipient list.
func (a Authority) Encrypt(p Pin, plain []byte) (proposal, ciphertext []byte, err error) {
	h, err := a.header(p)
	if err != nil || len(plain) < 1 || len(plain) > MaxCiphertext-40 {
		return nil, nil, ErrCheckpoint
	}
	ad, err := records.Canonical(h)
	if err != nil {
		return nil, nil, err
	}
	var key [chacha20poly1305.KeySize]byte
	defer clear(key[:])
	rand.Read(key[:])
	box, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, nil, ErrCheckpoint
	}
	nonce := make([]byte, box.NonceSize())
	rand.Read(nonce)
	ciphertext = box.Seal(nonce, nonce, plain, ad)
	m := manifest{Header: h, Digest: sha256.Sum256(ciphertext), Size: uint64(len(ciphertext))}
	for _, recipient := range a.Recipients {
		pub, err := ecdh.X25519().NewPublicKey(recipient[:])
		if err != nil {
			return nil, nil, ErrCheckpoint
		}
		pk, err := hpke.NewDHKEMPublicKey(pub)
		if err != nil {
			return nil, nil, ErrCheckpoint
		}
		wrapped, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), wrapInfo(ad, m.Digest, recipient), key[:])
		if err != nil || len(wrapped) != 80 {
			return nil, nil, ErrCheckpoint
		}
		m.Wraps = append(m.Wraps, [80]byte(wrapped))
	}
	raw, err := records.Canonical(m)
	if err != nil || len(raw) > MaxProposal {
		return nil, nil, ErrCheckpoint
	}
	return raw, ciphertext, nil
}

func (a Authority) match(p Pin, m manifest, ciphertext []byte) error {
	h, err := a.header(p)
	if err != nil || m.Header != h || len(m.Wraps) != len(a.Recipients) ||
		len(ciphertext) < 41 || len(ciphertext) > MaxCiphertext || m.Size != uint64(len(ciphertext)) ||
		sha256.Sum256(ciphertext) != m.Digest {
		return ErrCheckpoint
	}
	return nil
}

// CheckDraft is for proposals authenticated separately by the local journal.
func (a Authority) CheckDraft(p Pin, proposal, ciphertext []byte) error {
	if len(proposal) > MaxProposal {
		return ErrCheckpoint
	}
	m, err := records.DecodeUnsigned[manifest](proposal)
	if err != nil {
		return ErrCheckpoint
	}
	return a.match(p, m, ciphertext)
}

// ProposalEvent reads the event a draft commits to. The draft is not
// authenticated here: the caller compares the result with its own record.
func ProposalEvent(proposal []byte) (policy.Digest, error) {
	if len(proposal) == 0 || len(proposal) > MaxProposal {
		return policy.Digest{}, ErrCheckpoint
	}
	m, err := records.DecodeUnsigned[manifest](proposal)
	if err != nil {
		return policy.Digest{}, ErrCheckpoint
	}
	return m.Header.Event, nil
}

// Wrapped returns what the holder of one recipient key needs to get this
// revision's key: the HPKE info and its sealed copy. It is for a recipient
// whose private half lives in another program, such as the owner's signer.
// Like CheckDraft, it reads a proposal the caller authenticated separately.
func (a Authority) Wrapped(p Pin, proposal, ciphertext []byte, recipient [32]byte) ([]byte, []byte, error) {
	m, ad, err := a.draft(p, proposal, ciphertext)
	i := slices.Index(a.Recipients, recipient)
	if err != nil || i < 0 {
		return nil, nil, ErrCheckpoint
	}
	return wrapInfo(ad, m.Digest, recipient), m.Wraps[i][:], nil
}

// OpenKeyed decrypts the same revision with the key such a holder opened.
func (a Authority) OpenKeyed(p Pin, proposal, ciphertext, key []byte) ([]byte, error) {
	_, ad, err := a.draft(p, proposal, ciphertext)
	if err != nil {
		return nil, ErrCheckpoint
	}
	return openWith(key, ciphertext, ad)
}

func (a Authority) draft(p Pin, proposal, ciphertext []byte) (manifest, []byte, error) {
	if len(proposal) > MaxProposal {
		return manifest{}, nil, ErrCheckpoint
	}
	m, err := records.DecodeUnsigned[manifest](proposal)
	if err != nil || a.match(p, m, ciphertext) != nil {
		return manifest{}, nil, ErrCheckpoint
	}
	ad, err := records.Canonical(m.Header)
	if err != nil {
		return manifest{}, nil, ErrCheckpoint
	}
	return m, ad, nil
}

func openWith(key, ciphertext, ad []byte) ([]byte, error) {
	box, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, ErrCheckpoint
	}
	n := box.NonceSize()
	plain, err := box.Open(nil, ciphertext[:n], ciphertext[n:], ad)
	if err != nil {
		return nil, ErrCheckpoint
	}
	return plain, nil
}

// Open authenticates the independently pinned signed head before unwrapping.
// The result is a logical record, never an instruction to dispatch an effect.
func Open(anchor policy.Anchor, approval []byte, p Pin, head policy.Digest, obj Object, recipient *ecdh.PrivateKey) ([]byte, error) {
	_, _, plain, err := OpenLink(anchor, Link{Pin: p, Approval: approval, Object: obj}, head, recipient)
	return plain, err
}

// unwrap requires an authenticated manifest matched to this authority,
// its recipient list and the exact ciphertext by OpenLink.
func (a Authority) unwrap(m manifest, ciphertext []byte, recipient *ecdh.PrivateKey) ([]byte, error) {
	ad, err := records.Canonical(m.Header)
	if err != nil {
		return nil, ErrCheckpoint
	}
	for i, r := range a.Recipients {
		if !bytes.Equal(recipient.PublicKey().Bytes(), r[:]) {
			continue
		}
		sk, err := hpke.NewDHKEMPrivateKey(recipient)
		if err != nil {
			return nil, ErrCheckpoint
		}
		key, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), wrapInfo(ad, m.Digest, r), m.Wraps[i][:])
		if err != nil {
			return nil, ErrCheckpoint
		}
		defer clear(key)
		return openWith(key, ciphertext, ad)
	}
	return nil, ErrCheckpoint
}

// CheckPredecessor compares the sealed local draft with an independently
// retained hash of the previously verified envelope. Only that external
// pin establishes which signer and which revision were accepted.
func CheckPredecessor(stream policy.Digest, revision uint64, event, pin policy.Digest, proposal []byte, obj Object) error {
	if pin == (policy.Digest{}) || len(obj.Signature) > MaxSignature || sha256.Sum256(obj.Signature) != pin || len(proposal) > MaxProposal ||
		len(obj.Ciphertext) < 41 || len(obj.Ciphertext) > MaxCiphertext {
		return ErrCheckpoint
	}
	m, err := records.DecodeUnsigned[manifest](proposal)
	if err != nil || m.Header.Domain != "bunker/checkpoint" || m.Header.Version != 1 || m.Header.Stream != stream ||
		m.Header.Revision != revision || m.Header.Event != event || m.Size != uint64(len(obj.Ciphertext)) ||
		m.Digest != sha256.Sum256(obj.Ciphertext) || records.Verify(obj.Signature, m.Header.Signer[:], proposal) != nil {
		return ErrCheckpoint
	}
	return nil
}
