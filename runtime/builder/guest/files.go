// Package main implements the init process of the disposable Rust builder.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"unicode/utf8"
)

const (
	builderUID = 1000
	maxCore    = 2 << 20
	maxSource  = 256 << 10
	lockPin    = "5f5d93beda776ef19f6fb2de00ea35e20a6a9decceed1f47e74b18617dc2e04b"
)

var errInput = errors.New("invalid build input")

// Keep in sync with node/internal/build/source.go. All twelve files must
// match the revision. Ten paths also have independent fixed recipe pins.
var sources = map[string]string{
	"Cargo.lock":                        lockPin,
	"Cargo.toml":                        "2c810368ef5cf4157927145a977a769293afcfdf8ebf0f30bf6ba7a7a61c3576",
	"agent.wit":                         "65c9fd960ee021839410dd1ee57d3eb95ac871484fcb3bac636e61e27f77fd67",
	"rust-toolchain.toml":               "14c89c1fa4ec11e07caf45ad22d84d59915fa08f002b904f950722aff4f924d7",
	"sdk/rust/Cargo.toml":               "28c548009c1acf446f2e48b60a11e2d3c898bd13c5d19b30815ec04f668a52da",
	"sdk/rust/paper-index/Cargo.toml":   "d81f10fb1a3720664953ba49f99d3e3126f8bb4c3e3ee1bdb9d36951346c679a",
	"sdk/rust/paper-index/src/index.rs": "",
	"sdk/rust/paper-index/src/lib.rs":   "",
	"sdk/rust/src/lib.rs":               "29ce73c166196f71e9a868968fe5e098a253816b8cb75f47c438dc55d54580a4",
	"sdk/rust/tests/contract.rs":        "d970131151d1e3d4c4f4dd53229308e31d9070fbf2beaa868817bbd24b688220",
	"tests/fixtures/papers.json":        "d10d9c9888a48e4bc98824b2421bbf1692f817c6387dea65c0bf1b1d756b96ab",
	"tests/fixtures/papers.tsv":         "f9923512e57fc561b6c830cf74fdf3177b01416732f2532d6785f08e2108cc1e",
}

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func owned(info os.FileInfo, uid int) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid &&
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky|0022) == 0
}

// No child exists while PID 1 reads files. Check each path component and
// compare the opened inode before reading. Cargo may hard-link its exact
// deps output to the public target, but no other second link is accepted.
func readFile(path string, uid, limit int, alias string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || !owned(before, uid) ||
		before.Size() < 1 || before.Size() > int64(limit) {
		return nil, errInput
	}
	switch before.Sys().(*syscall.Stat_t).Nlink {
	case 1:
	case 2:
		if alias == "" {
			return nil, errInput
		}
		dir, err := os.Lstat(filepath.Dir(alias))
		if err != nil || !dir.IsDir() || !owned(dir, uid) {
			return nil, errInput
		}
		other, err := os.Lstat(alias)
		if err != nil || !os.SameFile(before, other) {
			return nil, errInput
		}
	default:
		return nil, errInput
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, errInput
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !owned(info, uid) || info.Size() != before.Size() {
		return nil, errInput
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, errInput
	}
	return data, nil
}

func checkSource(root string, expected [sha256.Size]byte) ([]byte, error) {
	if expected == [sha256.Size]byte{} {
		return nil, errInput
	}
	allowed := map[string]bool{".": true}
	for name := range sources {
		for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
			allowed[dir] = true
		}
	}
	var lock []byte
	pins := make([]sourcePin, 0, len(sources))
	remaining := maxSource
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return errInput
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return errInput
		}
		if entry.IsDir() {
			info, err := entry.Info()
			if err != nil || !allowed[name] || !owned(info, os.Geteuid()) {
				return errInput
			}
			return os.Chmod(path, 0755)
		}
		pin, ok := sources[name]
		if !ok {
			return errInput
		}
		data, err := readFile(path, os.Geteuid(), remaining, "")
		if err != nil || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 ||
			bytes.Contains(data, []byte("PRIVATE KEY-----")) || len(pins) >= len(sources) {
			return errInput
		}
		sum := sha256.Sum256(data)
		if pin != "" && hex.EncodeToString(sum[:]) != pin {
			return errInput
		}
		pins = append(pins, sourcePin{name, uint32(len(data)), sum})
		remaining -= len(data)
		if name == "Cargo.lock" {
			lock = data
		}
		return os.Chmod(path, 0444)
	})
	if err != nil {
		return nil, errInput
	}
	actual, err := sourceRevision(pins)
	if err != nil || actual != expected {
		return nil, errInput
	}
	return lock, nil
}

func readCore(work string, uid int) ([]byte, error) {
	dir := work
	for _, name := range []string{".", "target", "wasm32-unknown-unknown", "guest"} {
		dir = filepath.Join(dir, name)
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || !owned(info, uid) {
			return nil, errInput
		}
	}
	const file = "paper_index.wasm"
	data, err := readFile(filepath.Join(dir, file), uid, maxCore, filepath.Join(dir, "deps", file))
	if err != nil || !bytes.HasPrefix(data, []byte("\x00asm\x01\x00\x00\x00")) {
		return nil, errInput
	}
	// Full Wasm validation, packaging and byte comparison happen outside
	// this guest. The output remains untrusted even after a successful exit.
	return data, nil
}
