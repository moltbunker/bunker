//go:build darwin || linux

package wasmapp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/records"
)

// seeded matches the Rust authority tests, where key(n) uses [n; 32].
func seeded(n byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
}

func seededKey(n byte) [32]byte { return [32]byte(seeded(n).Public().(ed25519.PublicKey)) }

const v3Issued = 1_800_000_000

// program is a synthetic component of the given size. No worker runs it.
func program(size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(i*7 + i>>13)
	}
	copy(data, componentHeader)
	return data
}

func pieces(data []byte) [][32]byte {
	piece := artifacts.PieceSize(uint32(len(data)))
	var out [][32]byte
	for i := 0; i < len(data); i += piece {
		out = append(out, sha256.Sum256(data[i:min(i+piece, len(data))]))
	}
	return out
}

// v3Release is valid at v3Issued. Its keys, endpoints and values mirror
// the Rust placement fixture: owner 1, primaries 3 to 5, spares 6 and 7.
func v3Release(data []byte) Release {
	r := Release{Domain: "bunker/wasm-release", Version: 3, Network: "wasm", Owner: seededKey(1), Agent: [32]byte{2}, Generation: 1,
		Component: sha256.Sum256(data), Size: uint32(len(data)), Chunks: pieces(data), Receipt: [32]byte{11},
		Routes: []string{"shift"}, Probe: []byte{}, Expected: [32]byte{14},
		Providers: [3][32]byte{seededKey(3), seededKey(4), seededKey(5)},
		Endpoints: [3]string{"/ip4/127.0.0.1/tcp/4100", "/ip4/127.0.0.1/tcp/4101", "/ip4/127.0.0.1/udp/4102/quic-v1"},
		Spares: []Spare{{Slot: 1, Key: seededKey(6), Endpoint: "/ip4/127.0.0.1/tcp/4103"},
			{Slot: 3, Key: seededKey(7), Endpoint: "/ip4/127.0.0.1/udp/4104/quic-v1"}},
		Issued: v3Issued, Expires: v3Issued + 900, Memory: 512 << 20,
	}
	return r
}

// The exact bytes of this release are the shared vector in
// tests/fixtures/wasm-release-v3.hex. The Rust owner authority test
// go_release_v3_vector parses the same file. A program over 2 MiB makes
// every piece larger than one 16 KiB transfer.
func TestReleaseV3Vector(t *testing.T) {
	now := time.Unix(v3Issued, 0)
	data := program(3<<20 + 5)
	r := v3Release(data)
	if artifacts.PieceSize(r.Size) != 32<<10 || len(r.Chunks) != 97 {
		t.Fatal("unexpected piece layout")
	}
	raw, err := r.Payload(now)
	if err != nil {
		t.Fatal(err)
	}
	if raw[0] != 0xb4 {
		t.Fatal("version 3 must have 20 fields")
	}
	file, err := os.ReadFile("../../../tests/fixtures/wasm-release-v3.hex")
	if err != nil || strings.TrimSpace(string(file)) != hex.EncodeToString(raw) {
		t.Fatalf("shared vector differs (%v). Its bytes are:\n%x", err, raw)
	}
	signed, err := records.Seal(seeded(1), raw)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyRelease(signed, r.Owner, sha256.Sum256(raw), now)
	if err != nil || !reflect.DeepEqual(got, r) || got.CheckContent(data) != nil {
		t.Fatal("version 3 round trip", err)
	}
	if memory, reply := got.Limits(); memory != 512<<20 || reply != 256<<10 {
		t.Fatal("version 3 limits", memory, reply)
	}
}

func TestReleaseV3Refusals(t *testing.T) {
	now := time.Unix(v3Issued, 0)
	base := v3Release(program(3<<20 + 5))
	// Only counts and sizes matter here. Hashes need not match any bytes.
	sized := func(x *Release, size uint32, hashes int) {
		x.Size, x.Chunks = size, make([][32]byte, hashes)
		for i := range x.Chunks {
			x.Chunks[i] = [32]byte{9}
		}
	}
	accepted := map[string]func(*Release){
		"memory 64 KiB":   func(x *Release) { x.Memory = 64 << 10 },
		"memory 4 GiB":    func(x *Release) { x.Memory = 4 << 30 },
		"v3 at 64 MiB":    func(x *Release) { sized(x, artifacts.MaxSize, 128) },
		"v3 small":        func(x *Release) { sized(x, 2000, 1); x.Chunks[0] = x.Component },
		"v2 at 2 MiB":     func(x *Release) { x.Version, x.Memory = 2, 0; sized(x, 2<<20, 128) },
		"v3 at 2 MiB + 1": func(x *Release) { sized(x, 2<<20+1, 65) },
		"v3 with three spares": func(x *Release) {
			x.Spares = append(x.Spares[:1], Spare{Slot: 2, Key: seededKey(8), Endpoint: "/ip4/127.0.0.1/tcp/4105"}, x.Spares[1])
		},
		"v3 at 64 MiB - 1 byte": func(x *Release) { sized(x, artifacts.MaxSize-1, 128) },
	}
	refused := map[string]func(*Release){
		"v3 without memory":        func(x *Release) { x.Memory = 0 },
		"v2 with memory":           func(x *Release) { x.Version = 2 },
		"v1 with memory":           func(x *Release) { x.Version, x.Spares = 1, nil },
		"v4":                       func(x *Release) { x.Version = 4 },
		"memory 512 MiB + 1":       func(x *Release) { x.Memory = 512<<20 + 1 },
		"memory 64 KiB - 1":        func(x *Release) { x.Memory = 64<<10 - 1 },
		"memory over 4 GiB":        func(x *Release) { x.Memory = 4<<30 + 64<<10 },
		"memory far over 4 GiB":    func(x *Release) { x.Memory = math.MaxUint64 &^ (64<<10 - 1) },
		"v2 over 2 MiB":            func(x *Release) { x.Version, x.Memory = 2, 0; sized(x, 2<<20+1, 65) },
		"v2 over 2 MiB, transfers": func(x *Release) { x.Version, x.Memory = 2, 0; sized(x, 2<<20+1, 129) },
		"v3 over 64 MiB":           func(x *Release) { sized(x, artifacts.MaxSize+1, artifacts.Pieces(artifacts.MaxSize+1)) },
		"v3 one hash missing":      func(x *Release) { x.Chunks = x.Chunks[:96] },
		"v3 one hash extra":        func(x *Release) { x.Chunks = append(x.Chunks, x.Chunks[0]) },
		"v3 hash per transfer":     func(x *Release) { sized(x, x.Size, 193) },
		"v3 zero hash":             func(x *Release) { x.Chunks[5] = [32]byte{} },
		"v3 without spares":        func(x *Release) { x.Spares = nil },
	}
	for want, cases := range map[bool]map[string]func(*Release){true: accepted, false: refused} {
		for name, change := range cases {
			x := base
			x.Chunks = append([][32]byte(nil), base.Chunks...)
			x.Spares = append([]Spare(nil), base.Spares...)
			change(&x)
			raw, err := x.Payload(now)
			if (err == nil) != want {
				t.Errorf("%s: accepted %v", name, err == nil)
				continue
			}
			// The decoder repeats every check on signed bytes.
			if !want {
				if raw, err = records.Canonical(x); err != nil {
					t.Fatal(err)
				}
			}
			signed, err := records.Seal(seeded(1), raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyRelease(signed, x.Owner, sha256.Sum256(raw), now); (err == nil) != want {
				t.Errorf("%s: verified %v", name, err == nil)
			}
		}
	}
}

func TestReleaseLimitsAndContent(t *testing.T) {
	for _, tc := range []struct {
		version, memory uint64
		want            uint64
		reply           uint32
	}{
		{1, 0, 64 << 20, 64 << 10},
		{2, 0, 64 << 20, 64 << 10},
		{3, 64 << 10, 64 << 10, 256 << 10},
		{3, 4 << 30, 4 << 30, 256 << 10},
	} {
		memory, reply := Release{Version: tc.version, Memory: tc.memory}.Limits()
		if memory != tc.want || reply != tc.reply {
			t.Errorf("version %d: (%d, %d)", tc.version, memory, reply)
		}
	}

	data := program(3<<20 + 5)
	r := v3Release(data)
	if r.CheckContent(data) != nil {
		t.Fatal("refused the program")
	}
	last := len(data) - 1
	changed := bytes.Clone(data)
	changed[last] ^= 1
	if r.CheckContent(changed) == nil {
		t.Fatal("accepted a changed byte in the last piece")
	}
	// The whole-program digest alone is not enough: every piece must match.
	other := r
	other.Component = sha256.Sum256(changed)
	if other.CheckContent(changed) == nil {
		t.Fatal("accepted a program whose last piece differs from its hash")
	}
	other.Chunks = append([][32]byte(nil), r.Chunks...)
	other.Chunks[len(other.Chunks)-1] = sha256.Sum256(changed[(len(other.Chunks)-1)*(32<<10):])
	if other.CheckContent(changed) != nil {
		t.Fatal("refused a consistent program")
	}
	transfers := r
	transfers.Chunks = nil
	for i := 0; i < len(data); i += artifacts.ChunkSize {
		transfers.Chunks = append(transfers.Chunks, sha256.Sum256(data[i:min(i+artifacts.ChunkSize, len(data))]))
	}
	if transfers.CheckContent(data) == nil {
		t.Fatal("accepted one hash per transfer for a large program")
	}
}

// The largest version 3 body still fits the owner authority's 8,000 bytes
// and the signed release limit.
func TestReleaseV3WorstCaseSize(t *testing.T) {
	r := v3Release(program(64))
	r.Size, r.Chunks = artifacts.MaxSize, make([][32]byte, artifacts.MaxPieces)
	for i := range r.Chunks {
		r.Chunks[i] = [32]byte{0xff, byte(i)}
	}
	r.Generation, r.Previous = math.MaxInt64, [32]byte{3}
	r.Memory = 4 << 30
	r.Routes = nil
	for i := range 8 {
		r.Routes = append(r.Routes, string(rune('a'+i))+strings.Repeat("z", 62))
	}
	r.Probe = bytes.Repeat([]byte{0xff}, 1024)
	r.Endpoints = [3]string{"/ip4/127.0.0.1/udp/65531/quic-v1", "/ip4/127.0.0.1/udp/65532/quic-v1", "/ip4/127.0.0.1/udp/65533/quic-v1"}
	r.Spares = []Spare{{Slot: 1, Key: seededKey(6), Endpoint: "/ip4/127.0.0.1/udp/65534/quic-v1"},
		{Slot: 2, Key: seededKey(7), Endpoint: "/ip4/127.0.0.1/udp/65535/quic-v1"},
		{Slot: 3, Key: seededKey(8), Endpoint: "/ip4/127.0.0.1/udp/65530/quic-v1"}}
	r.Expires = math.MaxInt64 / 1000
	r.Issued = r.Expires - 3600
	now := time.Unix(r.Issued, 0)
	raw, err := records.Canonical(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("worst-case version 3 body: %d bytes, %d to spare", len(raw), 8000-len(raw))
	if _, err := r.Payload(now); err != nil || len(raw) > 8000 {
		t.Fatalf("worst case refused: %d bytes, %v", len(raw), err)
	}
	signed, err := records.Seal(seeded(1), raw)
	if err != nil || len(signed) > MaxReleaseBytes {
		t.Fatalf("signed worst case is %d bytes", len(signed))
	}
	if _, err := VerifyRelease(signed, r.Owner, sha256.Sum256(raw), now); err != nil {
		t.Fatal(err)
	}
}
