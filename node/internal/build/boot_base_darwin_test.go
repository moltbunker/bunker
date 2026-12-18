package build

import (
	"bytes"
	"context"
	"fmt"
	"testing"
)

func fixtureBase(init, probe []byte, mode int) []byte {
	// Only guest metadata, no device creation on the Mac.
	var image bytes.Buffer
	ino := 0
	entry := func(name string, mode, major, minor int, data []byte) {
		ino++
		links := 1
		if mode == 040755 {
			links = 2
		}
		image.WriteString("070701")
		for _, v := range []int{ino, mode, 0, 0, links, 0, len(data), 0, 0, major, minor, len(name) + 1, 0} {
			fmt.Fprintf(&image, "%08x", v)
		}
		image.WriteString(name)
		image.WriteByte(0)
		for image.Len()%4 != 0 {
			image.WriteByte(0)
		}
		image.Write(data)
		for image.Len()%4 != 0 {
			image.WriteByte(0)
		}
	}
	for _, name := range []string{"dev", "proc", "tmp"} {
		entry(name, 040755, 0, 0, nil)
	}
	entry("dev/console", 020600, 5, 1, nil)
	entry("dev/null", 020666, 1, 3, nil)
	entry("init", 0100555, 0, 0, init)
	if probe != nil {
		// Test the real phase launch path with a trusted probe that always
		// exits nonzero. No executable can produce a build result here.
		for _, name := range []string{"opt", "opt/rust", "opt/rust/bin"} {
			entry(name, 040755, 0, 0, nil)
		}
		entry("opt/rust/bin/cargo", mode, 0, 0, probe)
	}
	entry("TRAILER!!!", 0, 0, 0, nil)
	return image.Bytes()
}

// Keep the name length and padding correct so rejection is attributable
// to the actual path and inventory rather than an invalid record boundary.
func renameBasePath(t *testing.T, data []byte, old, name string) []byte {
	t.Helper()
	at := bytes.Index(data, []byte(old+"\x00"))
	if at < 110 {
		t.Fatal("fixture path missing")
	}
	out := bytes.Clone(data[:at])
	copy(out[at-16:], fmt.Sprintf("%08x", len(name)+1))
	out = append(out, name...)
	out = append(out, 0)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	return append(out, data[(at+len(old)+4)&^3:]...)
}

func TestBootBaseProfile(t *testing.T) {
	ctx := t.Context()
	for _, mode := range []int{0, 0o100444, 0o100555} {
		var probe []byte
		if mode != 0 {
			probe = []byte("probe")
		}
		for size := 1; size <= 4; size++ {
			// Header text inside a pinned program is opaque file data.
			raw := fixtureBase(append([]byte("070701source/crates/TRAILER!!!"), make([]byte, size)...), probe, mode)
			before := bytes.Clone(raw)
			if err := checkBootBase(ctx, raw); err != nil || !bytes.Equal(raw, before) {
				t.Fatal("changed or refused valid boot media", mode, size, err)
			}
		}
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if err := checkBootBase(stopped, fixtureBase([]byte("abc"), nil, 0)); err != context.Canceled {
		t.Fatal("lost cancellation", err)
	}
}

func TestBootBaseProgramBounds(t *testing.T) {
	payload := make([]byte, 8<<20+1)
	if err := checkBootBase(t.Context(), fixtureBase(payload[:len(payload)-1], nil, 0)); err != nil {
		t.Fatal("maximum init refused", err)
	}
	for _, raw := range [][]byte{
		fixtureBase(payload, nil, 0),
		fixtureBase([]byte("abc"), payload, 0o100555),
		fixtureBase(nil, nil, 0),
		fixtureBase([]byte("abc"), []byte{}, 0o100555),
	} {
		if err := checkBootBase(t.Context(), raw); err != ErrEnvironment {
			t.Fatal("invalid program size", err)
		}
	}
}

func TestBootBaseRejectsAliasesAndOverlap(t *testing.T) {
	raw := fixtureBase([]byte("abc"), []byte("probe"), 0o100555)
	for _, name := range []string{
		"source", "crates", "source/Cargo.toml", "CrAtEs/a.crate", "./source", "source/../opt",
		"tmp", "dev", "OPT", "/opt", "./opt", "../opt", "opt/", "opt//", "opt\x00hidden", "opt\\rust",
		"vendor", "cargo", "bunker-cargo.toml", "TRAILER!!!",
	} {
		if err := checkBootBase(t.Context(), renameBasePath(t, raw, "opt", name)); err != ErrEnvironment {
			t.Fatal("unexpected base path accepted", name)
		}
	}
}

func TestBootBaseRejectsNoncanonicalRecords(t *testing.T) {
	base := fixtureBase([]byte("abc"), nil, 0)
	probe := fixtureBase([]byte("abc"), []byte("probe"), 0o100555)
	reject := func(raw []byte) {
		t.Helper()
		if err := checkBootBase(t.Context(), raw); err != ErrEnvironment {
			t.Fatal("accepted malformed archive", len(raw), err)
		}
	}
	// No partial record, extra archive or block padding is a valid base.
	for i := range len(probe) {
		reject(probe[:i])
	}
	reject(append(bytes.Clone(base), probe...))
	reject(append(bytes.Clone(probe), 0, 0, 0, 0))
	reject(append(bytes.Clone(base), 0x1f, 0x8b, 0, 0))
	for _, mode := range []int{0o100755, 0o104555, 0o120777, 0o060600, 0o020600, 0o010444, 0o140444} {
		reject(fixtureBase([]byte("abc"), []byte("probe"), mode))
	}
	// Re-encode real metadata fields, including duplicate inodes, nonzero
	// ownership, hard links, data on a directory, devices and checksum.
	for _, tc := range []struct {
		name  string
		field int
		value string
	}{
		{"init", 0, "00000001"}, {"init", 1, "00008124"}, {"init", 2, "00000001"},
		{"init", 3, "00000001"}, {"init", 4, "00000002"}, {"init", 5, "00000001"},
		{"init", 6, "ffffffff"}, {"init", 6, "+0000003"}, {"init", 6, "0000000g"},
		{"dev", 6, "00000004"}, {"init", 7, "00000001"}, {"init", 8, "00000001"},
		{"dev/console", 9, "00000001"}, {"dev/null", 10, "00000001"},
		{"init", 11, "ffffffff"}, {"dev", 11, "00000000"}, {"dev", 12, "00000001"},
		{"proc", 4, "00000001"}, {"TRAILER!!!", 6, "00000001"}, {"TRAILER!!!", 0, "0000000B"},
	} {
		raw := bytes.Clone(probe)
		at := bytes.Index(raw, []byte(tc.name+"\x00")) - 110 + 6 + 8*tc.field
		if string(raw[at:at+8]) == tc.value {
			t.Fatal("fixture field unchanged", tc)
		}
		copy(raw[at:], tc.value)
		reject(raw)
	}
	for _, index := range []int{
		5, 110 + len("dev"), 110 + len("dev") + 1,
		bytes.Index(base, []byte("abc")) + 3, len(base) - 1,
	} {
		raw := bytes.Clone(base)
		raw[index] ^= 1
		reject(raw)
	}
}
