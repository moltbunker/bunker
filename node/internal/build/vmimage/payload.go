// Package vmimage encodes public builder inputs without walking host paths.
package vmimage

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strings"
)

const (
	sourceCount = 12
	crateCount  = 34
	maxPath     = 128
	maxSource   = 256 << 10
	maxCrate    = 512 << 10
	maxCrates   = 4 << 20
	maxPayload  = 5 << 20

	directoryMode = 0o040755
	fileMode      = 0o100444
	headerBytes   = 110
)

var (
	errPayload = errors.New("invalid VM input archive")
	component  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*(\.[a-zA-Z0-9_-]+)*$`)
	crate      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]*-[0-9]+\.[0-9]+\.[0-9]+\.crate$`)
)

type entry struct {
	name string
	mode uint32
	data []byte
}

// Payload returns a standalone newc archive rooted at source/ and crates/.
// The caller authenticates the inventory and contents, checks that the base
// image reserves both paths and starts this member on a four-byte boundary.
func Payload(ctx context.Context, files, crates map[string][]byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(files) != sourceCount || len(crates) != crateCount {
		return nil, errPayload
	}
	// Track parent paths too. A directory can be shared only if both its
	// spelling and type agree, irrespective of map traversal order.
	entries := make(map[string]entry)
	add := func(e entry) error {
		key := strings.ToLower(e.name)
		if prev, ok := entries[key]; ok {
			if prev.name != e.name || prev.mode != directoryMode || e.mode != directoryMode {
				return errPayload
			}
			return nil
		}
		entries[key] = e
		return nil
	}
	entries["source"] = entry{name: "source", mode: directoryMode}
	entries["crates"] = entry{name: "crates", mode: directoryMode}
	remaining := maxSource
	for name, data := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(name) > maxPath || len(data) == 0 || len(data) > remaining {
			return nil, errPayload
		}
		remaining -= len(data)
		dir := "source"
		for {
			part, rest, nested := strings.Cut(name, "/")
			if !component.MatchString(part) {
				return nil, errPayload
			}
			dir += "/" + part
			if !nested {
				if err := add(entry{dir, fileMode, data}); err != nil {
					return nil, err
				}
				break
			}
			if err := add(entry{name: dir, mode: directoryMode}); err != nil {
				return nil, err
			}
			name = rest
		}
	}
	remaining = maxCrates
	for name, data := range crates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(name) > maxPath || !crate.MatchString(name) || len(data) == 0 || len(data) > maxCrate || len(data) > remaining {
			return nil, errPayload
		}
		remaining -= len(data)
		if err := add(entry{"crates/" + name, fileMode, data}); err != nil {
			return nil, err
		}
	}

	trailer := entry{name: "TRAILER!!!"}
	size := trailer.size()
	ordered := make([]entry, 0, len(entries))
	for _, e := range entries {
		size += e.size()
		ordered = append(ordered, e)
	}
	if size > maxPayload {
		return nil, errPayload
	}
	// Sorting by full name always puts each directory before its children.
	slices.SortFunc(ordered, func(a, b entry) int { return strings.Compare(a.name, b.name) })
	out := make([]byte, 0, size)
	for i, e := range ordered {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out = e.appendTo(out, uint32(i+1))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return trailer.appendTo(out, 0), nil
}

func align(n int) int { return (n + 3) &^ 3 }

func (e entry) size() int { return align(headerBytes+len(e.name)+1) + align(len(e.data)) }

func (e entry) appendHeader(out []byte, ino uint32) []byte {
	links := uint32(1)
	if e.mode == directoryMode {
		links = 2
	}
	// newc fields are eight ASCII hex digits. UID, GID, mtime, device
	// numbers and checksum stay zero. Only directories have multiple links.
	out = append(out, "070701"...)
	for _, n := range [...]uint32{ino, e.mode, 0, 0, links, 0, uint32(len(e.data)), 0, 0, 0, 0, uint32(len(e.name) + 1), 0} {
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], n)
		out = hex.AppendEncode(out, raw[:])
	}
	out = append(out, e.name...)
	out = append(out, 0)
	return out[:align(len(out))]
}

func (e entry) appendTo(out []byte, ino uint32) []byte {
	out = e.appendHeader(out, ino)
	out = append(out, e.data...)
	return out[:align(len(out))]
}
