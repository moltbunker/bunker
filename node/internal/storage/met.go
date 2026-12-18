package storage

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"

	"bunker.local/node/internal/records"
)

// Where this node last reached each peer without a meeting point. It is a
// hint for finding the peer again, never a reason to trust it: the peer
// still has to be invited and to prove its key. One line per peer.
const (
	metFile     = "peers-met"
	maxMet      = 16
	maxMetBytes = 4096
)

// Met is one peer and the address it was last reached at.
type Met struct {
	Public  ed25519.PublicKey
	Address string
}

// KeptMet returns the kept addresses, or nil when the profile has none.
func KeptMet(dir string) ([]Met, error) {
	raw, err := readKept(dir, metFile, maxMetBytes)
	if err != nil || raw == nil {
		return nil, err
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		return nil, ErrState
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) > maxMet {
		return nil, ErrState
	}
	seen := make(map[string]bool, len(lines))
	out := make([]Met, 0, len(lines))
	for _, line := range lines {
		pin, address, ok := strings.Cut(line, " ")
		key, err := hex.DecodeString(pin)
		if !ok || err != nil || hex.EncodeToString(key) != pin || !records.ValidIssuer(key) || seen[pin] || !plainAddress(address) {
			return nil, ErrState
		}
		seen[pin] = true
		out = append(out, Met{Public: key, Address: address})
	}
	return out, nil
}

// KeepMet replaces the kept addresses. An empty set is kept as no file would
// be: the caller has nothing to find again.
func KeepMet(dir string, met []Met) error {
	if len(met) == 0 || len(met) > maxMet {
		return ErrState
	}
	var b strings.Builder
	seen := make(map[string]bool, len(met))
	for _, m := range met {
		pin := hex.EncodeToString(m.Public)
		if !records.ValidIssuer(m.Public) || seen[pin] || !plainAddress(m.Address) {
			return ErrState
		}
		seen[pin] = true
		b.WriteString(pin + " " + m.Address + "\n")
	}
	return writeKept(dir, metFile, maxMetBytes, []byte(b.String()))
}

// The transport checks the address before it dials. Here it only has to be
// one short printable word, so a line stays a line.
func plainAddress(a string) bool {
	if len(a) < 8 || len(a) > 128 || a[0] != '/' {
		return false
	}
	for _, c := range []byte(a) {
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}
