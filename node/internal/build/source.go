package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"unicode/utf8"

	"bunker.local/node/internal/policy"
)

const maxSource = 256 << 10

// In canonical path order. Only the two Rust implementation files belong
// to the author. Changing any other byte requires recipe review. The
// reduced workspace excludes the worker and owner authority.
var inputs = [...]struct{ path, pin string }{
	{"Cargo.lock", "5f5d93beda776ef19f6fb2de00ea35e20a6a9decceed1f47e74b18617dc2e04b"},
	{"Cargo.toml", "2c810368ef5cf4157927145a977a769293afcfdf8ebf0f30bf6ba7a7a61c3576"},
	{"agent.wit", "65c9fd960ee021839410dd1ee57d3eb95ac871484fcb3bac636e61e27f77fd67"},
	{"rust-toolchain.toml", "14c89c1fa4ec11e07caf45ad22d84d59915fa08f002b904f950722aff4f924d7"},
	{"sdk/rust/Cargo.toml", "28c548009c1acf446f2e48b60a11e2d3c898bd13c5d19b30815ec04f668a52da"},
	{"sdk/rust/paper-index/Cargo.toml", "d81f10fb1a3720664953ba49f99d3e3126f8bb4c3e3ee1bdb9d36951346c679a"},
	{"sdk/rust/paper-index/src/index.rs", ""},
	{"sdk/rust/paper-index/src/lib.rs", ""},
	{"sdk/rust/src/lib.rs", "29ce73c166196f71e9a868968fe5e098a253816b8cb75f47c438dc55d54580a4"},
	{"sdk/rust/tests/contract.rs", "d970131151d1e3d4c4f4dd53229308e31d9070fbf2beaa868817bbd24b688220"},
	{"tests/fixtures/papers.json", "d10d9c9888a48e4bc98824b2421bbf1692f817c6387dea65c0bf1b1d756b96ab"},
	{"tests/fixtures/papers.tsv", "f9923512e57fc561b6c830cf74fdf3177b01416732f2532d6785f08e2108cc1e"},
}

func freezeSource(ctx context.Context, src []Source) ([]Source, []filePin, uint32, error) {
	if len(src) != len(inputs) {
		return nil, nil, 0, ErrInput
	}
	byPath := make(map[string][]byte, len(src))
	var size uint32
	for _, file := range src {
		if err := ctx.Err(); err != nil {
			return nil, nil, 0, err
		}
		if file.Class != policy.Public || len(file.Path) > 128 || len(file.Data) == 0 ||
			len(file.Data) > maxSource-int(size) || byPath[file.Path] != nil {
			return nil, nil, 0, ErrInput
		}
		size += uint32(len(file.Data))
		byPath[file.Path] = file.Data
	}
	files := make([]Source, len(inputs))
	pins := make([]filePin, len(inputs))
	for i, expected := range inputs {
		data := bytes.Clone(byPath[expected.path])
		if len(data) == 0 || !utf8.Valid(data) || bytes.ContainsRune(data, 0) ||
			bytes.Contains(data, []byte("PRIVATE KEY-----")) {
			return nil, nil, 0, ErrInput
		}
		sum := sha256.Sum256(data)
		if expected.pin != "" && hex.EncodeToString(sum[:]) != expected.pin {
			return nil, nil, 0, ErrInput
		}
		files[i] = Source{expected.path, policy.Public, data}
		pins[i] = filePin{expected.path, uint32(len(data)), sum}
	}
	return files, pins, size, nil
}
