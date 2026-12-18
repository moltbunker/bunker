//go:build linux && arm64

package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"syscall"
)

// Cargo may hard-link the deliverable to its copy under deps/. Inspect it
// only after the compiler namespace is gone, beneath the per-build tmpfs.
func readRust(dir string, uid int) ([]byte, string) {
	const wasm = "build/wasm32-unknown-unknown/release/agent.wasm"
	const limit = 2 << 20
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "rust-workdir"
	}
	defer root.Close()
	info, err := root.Lstat(wasm)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 8 || info.Size() > limit ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 {
		return nil, "rust-output"
	}
	st := info.Sys().(*syscall.Stat_t)
	if int(st.Uid) != uid || st.Nlink < 1 || st.Nlink > 2 {
		return nil, "rust-ownership"
	}
	file, err := root.OpenFile(wasm, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "rust-open"
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, "rust-open"
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, "rust-read"
	}
	module, reason := stripRustGlobals(data)
	if reason != "" {
		return nil, reason
	}
	return stripMetadata(module)
}

// The wasm32-unknown-unknown cdylib linker exports two layout globals.
// Remove only these public names, preserving the globals themselves and
// every other export for the independent validator's strict ABI check.
func stripRustGlobals(buf []byte) ([]byte, string) {
	if !bytes.HasPrefix(buf, []byte("\x00asm\x01\x00\x00\x00")) {
		return nil, "rust-header"
	}
	for rest := buf[8:]; len(rest) > 0; {
		size, n := binary.Uvarint(rest[1:])
		if n <= 0 || n > 5 || size > uint64(len(rest)-1-n) {
			return nil, "rust-section"
		}
		end := 1 + n + int(size)
		if rest[0] != 7 {
			rest = rest[end:]
			continue
		}
		section := rest[1+n : end]
		count, n := binary.Uvarint(section)
		if n <= 0 || n > 5 || count < 4 || count > 6 || len(section) > 8192 {
			return nil, "rust-exports"
		}
		section = section[n:]
		body := []byte{4}
		var removed uint64
		for i := uint64(0); i < count; i++ {
			length, n := binary.Uvarint(section)
			if n <= 0 || n > 5 || len(section) <= n || length >= uint64(len(section)-n) {
				return nil, "rust-name"
			}
			k := n + int(length)
			name, kind := string(section[n:k]), section[k]
			_, m := binary.Uvarint(section[k+1:])
			if m <= 0 || m > 5 {
				return nil, "rust-index"
			}
			entry := section[:k+1+m]
			section = section[len(entry):]
			if kind == 3 && (name == "__data_end" || name == "__heap_base") {
				removed++
				continue
			}
			body = append(body, entry...)
		}
		if len(section) != 0 || count-removed != 4 {
			return nil, "rust-abi"
		}
		out := binary.AppendUvarint(buf[:len(buf)-len(rest)+1], uint64(len(body)))
		out = append(out, body...)
		return append(out, rest[end:]...), ""
	}
	return nil, "rust-exports"
}
