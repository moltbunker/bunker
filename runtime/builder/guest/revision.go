package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
)

// The command line comes from the measured launcher. The public challenge
// identifies this boot. The separate revision must match the source tree.
func bootRevision(args []string) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(args) != 4 || args[0] == "" || args[1] != "bunker-build-v2" {
		return zero, errInput
	}
	var value [sha256.Size]byte
	for _, raw := range args[2:] {
		if len(raw) != hex.EncodedLen(len(value)) {
			return zero, errInput
		}
		if _, err := hex.Decode(value[:], []byte(raw)); err != nil || value == zero || hex.EncodeToString(value[:]) != raw {
			return zero, errInput
		}
	}
	return value, nil
}

type sourcePin struct {
	path string
	size uint32
	sum  [sha256.Size]byte
}

// Only the unsigned sizes and text lengths of this fixed record are
// variable. Use the shortest deterministic CBOR representation of each.
func revisionHead(out []byte, kind byte, n uint32) []byte {
	switch {
	case n < 24:
		return append(out, kind|byte(n))
	case n <= 0xff:
		return append(out, kind|24, byte(n))
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16(append(out, kind|25), uint16(n))
	default:
		return binary.BigEndian.AppendUint32(append(out, kind|26), n)
	}
}

// Reproduce the controller's public source revision independently. The
// guest does not deserialize a host-provided manifest or trust archive
// order. Each digest and length comes from the same checked file read.
func sourceRevision(pins []sourcePin) ([sha256.Size]byte, error) {
	const count = 12
	var zero [sha256.Size]byte
	if len(pins) != count || len(sources) != count {
		return zero, errInput
	}
	slices.SortFunc(pins, func(a, b sourcePin) int { return strings.Compare(a.path, b.path) })
	out := make([]byte, 0, 2048)
	text := func(s string) {
		out = revisionHead(out, 0x60, uint32(len(s)))
		out = append(out, s...)
	}
	// ["bunker/source-revision", 1, "paper-index", [pins...]]
	out = append(out, 0x84)
	text("bunker/source-revision")
	out = append(out, 1)
	text("paper-index")
	out = append(out, 0x80|count)
	remaining := uint32(maxSource)
	for i, pin := range pins {
		if _, ok := sources[pin.path]; !ok || len(pin.path) > 128 ||
			i > 0 && pins[i-1].path == pin.path || pin.size == 0 || pin.size > remaining {
			return zero, errInput
		}
		remaining -= pin.size
		// {1: path, 2: size, 3: SHA-256 as a 32-byte string}
		out = append(out, 0xa3, 1)
		text(pin.path)
		out = revisionHead(append(out, 2), 0, pin.size)
		out = append(out, 3, 0x58, sha256.Size)
		out = append(out, pin.sum[:]...)
	}
	return sha256.Sum256(out), nil
}
