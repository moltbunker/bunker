//go:build (darwin && cgo) || linux

package secretstore

import (
	"crypto/rand"
	"encoding/binary"

	"golang.org/x/crypto/chacha20poly1305"
)

// A bounded binary envelope lets us wipe its single plaintext allocation.
// The labels, the value lengths and all grant metadata are inside the AEAD.
// Each entry has two one-byte label lengths, a node ID, two nanosecond
// timestamps and a two-byte value length.
const (
	fixed     = 1 + 1 + 32 + 8 + 8 + 2
	nonceSize = chacha20poly1305.NonceSizeX
	maxSealed = nonceSize + 1 + MaxSecrets*(fixed+2*maxLabel+MaxValueBytes) + chacha20poly1305.Overhead
)

func (s *Store) aad() []byte {
	data := append([]byte("bunker/wasm/local-secrets/v1\x00"), s.owner[:]...)
	return append(data, s.agent[:]...)
}

func (s *Store) seal(v vault) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(s.key[:])
	if err != nil || len(v) > MaxSecrets {
		return nil, ErrStorage
	}
	n := 1
	for name, e := range v {
		n += fixed + len(name) + len(e.binding) + len(e.value)
	}
	plain := make([]byte, 0, n)
	defer clear(plain[:n])
	plain = append(plain, byte(len(v)))
	for name, e := range v {
		plain = append(plain, byte(len(name)), byte(len(e.binding)))
		plain = append(plain, e.node[:]...)
		plain = binary.BigEndian.AppendUint64(plain, uint64(e.issued))
		plain = binary.BigEndian.AppendUint64(plain, uint64(e.until))
		plain = binary.BigEndian.AppendUint16(plain, uint16(len(e.value)))
		plain = append(plain, name...)
		plain = append(plain, e.binding...)
		plain = append(plain, e.value...)
	}
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	return aead.Seal(nonce, nonce, plain, s.aad()), nil
}

// openSealed returns a view into a single decrypted buffer. The caller
// clears it before releasing the transaction lock.
func (s *Store) openSealed(raw []byte) (vault, []byte, error) {
	if len(raw) < nonceSize+chacha20poly1305.Overhead+1 || len(raw) > maxSealed {
		return nil, nil, ErrStorage
	}
	aead, err := chacha20poly1305.NewX(s.key[:])
	if err != nil {
		return nil, nil, ErrStorage
	}
	plain, err := aead.Open(nil, raw[:nonceSize], raw[nonceSize:], s.aad())
	if err != nil {
		return nil, nil, ErrStorage
	}
	v := decode(plain)
	if v == nil {
		clear(plain)
		return nil, nil, ErrStorage
	}
	return v, plain, nil
}

func decode(raw []byte) vault {
	if len(raw) == 0 || raw[0] > MaxSecrets {
		return nil
	}
	count := int(raw[0])
	raw = raw[1:]
	v := make(vault, count)
	for range count {
		if len(raw) < fixed {
			return nil
		}
		n, b, m := int(raw[0]), int(raw[1]), int(binary.BigEndian.Uint16(raw[50:52]))
		e := entry{
			node:   [32]byte(raw[2:34]),
			issued: int64(binary.BigEndian.Uint64(raw[34:42])),
			until:  int64(binary.BigEndian.Uint64(raw[42:50])),
		}
		raw = raw[fixed:]
		if len(raw) < n+b+m || m < 1 || m > MaxValueBytes {
			return nil
		}
		name := string(raw[:n])
		e.binding = string(raw[n : n+b])
		if _, dup := v[name]; dup || !ValidName(name) {
			return nil
		}
		if b == 0 {
			if e.node != [32]byte{} || e.issued != 0 || e.until != 0 {
				return nil
			}
		} else if !ValidName(e.binding) || e.node == [32]byte{} || e.issued <= 0 ||
			e.until <= e.issued || e.until-e.issued > int64(MaxGrant) {
			return nil
		}
		e.value = raw[n+b : n+b+m : n+b+m]
		v[name] = e
		raw = raw[n+b+m:]
	}
	if len(raw) != 0 {
		return nil
	}
	return v
}
