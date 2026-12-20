//go:build (darwin && cgo) || linux

package agentstore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storageauth"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	domain      = "bunker/private-catalog"
	chunkSize   = 256 << 10
	overhead    = chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead
	MaxFile     = 100 << 20
	MaxValue    = 1 << 20
	MaxItems    = 1024
	MaxName     = 128
	grace       = 30 * 24 * time.Hour
	MaxLifetime = 366 * 24 * time.Hour
)

var (
	ErrInvalid     = errors.New("invalid storage record")
	ErrDenied      = errors.New("storage operation denied")
	ErrConflict    = errors.New("storage revision changed")
	ErrQuota       = errors.New("storage limit exceeded")
	ErrMissing     = errors.New("storage item missing")
	ErrUnavailable = errors.New("storage quorum unavailable")
	ErrSandbox     = errors.New("storage worker unavailable")
)

type digest = [32]byte

func Encode(id digest) string { return hex.EncodeToString(id[:]) }
func Decode(s string) (digest, error) {
	var d digest
	if len(s) != 64 || strings.ToLower(s) != s {
		return d, ErrInvalid
	}
	if _, err := hex.Decode(d[:], []byte(s)); err != nil || d == (digest{}) {
		return digest{}, ErrInvalid
	}
	return d, nil
}

func Tier(name string) int64 {
	switch name {
	case "minimal":
		return 1 << 30
	case "standard":
		return 5 << 30
	case "performance":
		return 20 << 30
	}
	return 0
}

type object struct {
	ID   digest `cbor:"1,keyasint"`
	Size int64  `cbor:"2,keyasint"`
	File bool   `cbor:"3,keyasint"`
	Sum  digest `cbor:"4,keyasint"`
}

func (b object) valid() bool {
	return b.ID != (digest{}) && b.Size >= 0 && b.Size <= MaxFile && (b.File || b.Size <= MaxValue)
}
func (b object) parts() int { return max(1, int((b.Size+chunkSize-1)/chunkSize)) }
func (b object) length(i int) int {
	if i < 0 || i >= b.parts() {
		return -1
	}
	return min(chunkSize, int(b.Size)-i*chunkSize) + overhead
}

type catalog struct {
	Domain   string   `cbor:"1,keyasint"`
	Version  uint64   `cbor:"2,keyasint"`
	Owner    digest   `cbor:"3,keyasint"`
	Agent    digest   `cbor:"4,keyasint"`
	Revision uint64   `cbor:"5,keyasint"`
	Previous digest   `cbor:"6,keyasint"`
	Writer   digest   `cbor:"7,keyasint"` // SHA-256 of the current client's TLS public key
	Expires  int64    `cbor:"8,keyasint"`
	Objects  []object `cbor:"9,keyasint"`
	Index    []byte   `cbor:"10,keyasint"` // authenticated, encrypted item names in object order
}
type record struct {
	Cert   []byte `cbor:"1,keyasint"`
	Signed []byte `cbor:"2,keyasint"`
}

func (c catalog) total() int64 {
	var n int64
	for _, b := range c.Objects {
		n += b.Size
	}
	return n
}
func (c catalog) find(id digest) (object, bool) {
	for _, b := range c.Objects {
		if b.ID == id {
			return b, true
		}
	}
	return object{}, false
}
func (r record) hash() digest {
	if len(r.Signed) == 0 {
		return digest{}
	}
	return sha256.Sum256(r.Signed)
}
func (r record) verify(owner, agent digest) (catalog, error) {
	var empty catalog
	pub, err := storageauth.Verify(r.Cert, owner, agent)
	if err != nil || len(r.Signed) > 384<<10 {
		return empty, ErrInvalid
	}
	c, err := records.OpenTyped[catalog](r.Signed, pub[:])
	if err != nil || c.Domain != domain || c.Version != 1 || c.Owner != owner || c.Agent != agent || c.Revision == 0 || c.Revision >= math.MaxInt64 || (c.Revision == 1) != (c.Previous == (digest{})) || c.Writer == (digest{}) || c.Expires <= 0 || c.Expires > math.MaxInt64-int64(grace/time.Second) || c.Objects == nil || len(c.Objects) > MaxItems || len(c.Index) < overhead || len(c.Index) > 160<<10 {
		return empty, ErrInvalid
	}
	seen := make(map[digest]bool)
	for _, b := range c.Objects {
		if !b.valid() || b.Sum == (digest{}) || seen[b.ID] {
			return empty, ErrInvalid
		}
		seen[b.ID] = true
	}
	return c, nil
}

func sign(a *storageauth.Access, c catalog, names []string) (record, error) {
	if a.Validate() != nil || len(names) != len(c.Objects) {
		return record{}, ErrDenied
	}
	c.Domain, c.Version, c.Owner, c.Agent = domain, 1, a.Owner, a.Agent
	index, err := records.Canonical(names)
	if err != nil {
		return record{}, ErrInvalid
	}
	defer clear(index)
	c.Index, err = encrypt(a, index, digest{}, c.Revision, 0)
	if err != nil {
		return record{}, err
	}
	raw, err := records.Canonical(c)
	if err != nil {
		return record{}, ErrInvalid
	}
	key := ed25519.NewKeyFromSeed(a.Seed[:])
	defer clear(key)
	signed, err := records.Seal(key, raw)
	if err != nil {
		return record{}, ErrInvalid
	}
	return record{Cert: a.Certificate, Signed: signed}, nil
}

func validName(s string) bool {
	if len(s) == 0 || len(s) > MaxName || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func (c catalog) names(a *storageauth.Access) ([]string, error) {
	raw, err := decrypt(a, c.Index, digest{}, c.Revision, 0)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(raw)
	names, err := records.DecodeUnsigned[[]string](raw)
	if err != nil || len(names) != len(c.Objects) {
		return nil, ErrInvalid
	}
	seen := map[string]bool{}
	for _, name := range names {
		if !validName(name) || seen[name] {
			return nil, ErrInvalid
		}
		seen[name] = true
	}
	return names, nil
}

func associated(a *storageauth.Access, id digest, seq uint64, size int64) []byte {
	ad, _ := records.Canonical([]any{"bunker/private-data", uint64(1), "wasm", a.Owner[:], a.Agent[:], id[:], seq, size})
	return ad
}
func encrypt(a *storageauth.Access, in []byte, id digest, seq uint64, size int64) ([]byte, error) {
	box, err := chacha20poly1305.NewX(a.Data[:])
	if err != nil {
		return nil, ErrInvalid
	}
	nonce := make([]byte, box.NonceSize())
	rand.Read(nonce)
	ad := associated(a, id, seq, size)
	if len(ad) == 0 {
		return nil, ErrInvalid
	}
	return box.Seal(nonce, nonce, in, ad), nil
}
func decrypt(a *storageauth.Access, in []byte, id digest, seq uint64, size int64) ([]byte, error) {
	box, err := chacha20poly1305.NewX(a.Data[:])
	if err != nil || len(in) < overhead {
		return nil, ErrInvalid
	}
	ad := associated(a, id, seq, size)
	if len(ad) == 0 {
		return nil, ErrInvalid
	}
	n := box.NonceSize()
	plain, err := box.Open(nil, in[:n], in[n:], ad)
	if err != nil {
		return nil, ErrInvalid
	}
	return plain, nil
}

func equalRecord(x, y record) bool {
	return bytes.Equal(x.Signed, y.Signed) && bytes.Equal(x.Cert, y.Cert)
}
