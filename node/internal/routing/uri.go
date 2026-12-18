//go:build darwin || linux

package routing

import (
	"encoding/hex"
	"strings"
)

// ParsePinned accepts only an exact, release-pinned public paper URI.
// A syntactically valid reference grants no authority.
func ParsePinned(uri string) (agent, digest [32]byte, err error) {
	const prefix, separator = "bunker://", "/paper-index@"
	if len(uri) != len(prefix)+64+len(separator)+64 || !strings.HasPrefix(uri, prefix) {
		return agent, digest, ErrInvalid
	}
	a, d, found := strings.Cut(uri[len(prefix):], separator)
	decode := func(s string, dst *[32]byte) bool {
		if len(s) != 64 {
			return false
		}
		_, err := hex.Decode(dst[:], []byte(s))
		return err == nil && *dst != [32]byte{} && hex.EncodeToString(dst[:]) == s
	}
	if !found || !decode(a, &agent) || !decode(d, &digest) {
		return [32]byte{}, [32]byte{}, ErrInvalid
	}
	return agent, digest, nil
}
