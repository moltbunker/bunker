package build

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
)

// The v3 refusal profile has only init and an optional cargo probe.
// Qualifying a compiler requires a separate review of its layout and limits.
const maxBootProgram = 8 << 20

type bootRecord struct {
	name               string
	mode, major, minor uint32
}

// Require a single canonical newc member before appending the separately
// measured payload. Exact, ordered names exclude aliases, duplicate entries,
// and any base path under source/ or crates/. Never extract onto the host.
func checkBootBase(ctx context.Context, data []byte) error {
	return checkBaseLayout(ctx, data, true)
}

func checkBaseLayout(ctx context.Context, data []byte, allowProbe bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxHVFBase || len(data)%4 != 0 {
		return ErrEnvironment
	}
	var ino uint32
	check := func(records ...bootRecord) error {
		for _, record := range records {
			if err := ctx.Err(); err != nil {
				return err
			}
			ino++
			rest, ok := record.consume(data, ino)
			if !ok {
				return ErrEnvironment
			}
			data = rest
		}
		return nil
	}
	if err := check(
		bootRecord{"dev", 0o040755, 0, 0},
		bootRecord{"proc", 0o040755, 0, 0},
		bootRecord{"tmp", 0o040755, 0, 0},
		bootRecord{"dev/console", 0o020600, 5, 1},
		bootRecord{"dev/null", 0o020666, 1, 3},
		bootRecord{"init", 0o100555, 0, 0},
	); err != nil {
		return err
	}
	trailer := bootRecord{name: "TRAILER!!!"}
	if allowProbe && len(data) > trailer.headerSize() {
		if err := check(
			bootRecord{"opt", 0o040755, 0, 0},
			bootRecord{"opt/rust", 0o040755, 0, 0},
			bootRecord{"opt/rust/bin", 0o040755, 0, 0},
			bootRecord{"opt/rust/bin/cargo", 0o100555, 0, 0},
		); err != nil {
			return err
		}
	}
	if err := check(trailer); err != nil {
		return err
	}
	if len(data) != 0 {
		return ErrEnvironment
	}
	return ctx.Err()
}

const newcHeader = 110

func (r bootRecord) headerSize() int { return (newcHeader + len(r.name) + 1 + 3) &^ 3 }

// All offsets use the expected name and bounded file size. Neither the
// declared path length nor an untrusted offset controls a slice or allocation.
func (r bootRecord) consume(raw []byte, ino uint32) ([]byte, bool) {
	start := r.headerSize()
	end := newcHeader + len(r.name)
	var zeros [4]byte
	if len(raw) < start || string(raw[:6]) != "070701" ||
		string(raw[newcHeader:end]) != r.name || !bytes.Equal(raw[end:start], zeros[:start-end]) {
		return nil, false
	}
	var header [13 * 4]byte
	text := raw[6:newcHeader]
	if _, err := hex.Decode(header[:], text); err != nil || bytes.ContainsAny(text, "ABCDEF") {
		return nil, false
	}
	var fields [13]uint32
	for i := range fields {
		fields[i] = binary.BigEndian.Uint32(header[i*4:])
	}
	size := fields[6]
	links := uint32(1)
	if r.mode == 0o040755 {
		links = 2
	}
	if r.name == "opt/rust/bin/cargo" && fields[1] == 0o100444 {
		r.mode = 0o100444 // The non-executable probe exercises a guest refusal.
	}
	if r.mode == 0o100555 || r.mode == 0o100444 {
		if size == 0 || size > maxBootProgram {
			return nil, false
		}
	} else if size != 0 {
		return nil, false
	}
	if fields != [13]uint32{ino, r.mode, 0, 0, links, 0, size, 0, 0, r.major, r.minor, uint32(len(r.name) + 1), 0} {
		return nil, false
	}
	end = start + int(size)
	next := (end + 3) &^ 3
	if next > len(raw) || !bytes.Equal(raw[end:next], zeros[:next-end]) {
		return nil, false
	}
	return raw[next:], true
}
