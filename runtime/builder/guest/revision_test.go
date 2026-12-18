package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	indexPath        = "sdk/rust/paper-index/src/index.rs"
	libPath          = "sdk/rust/paper-index/src/lib.rs"
	originalRevision = "e0041753f7a4bfaff74ec7a32c051b1378f298d684c0f090272d63cdf1c2ce1b"
	launchRevision   = "40603db3471bfc0dc75280825d501671e44ce7ef31d9004674c49ea74cee9e27"
	editedRevision   = "ea29a0c660b309246618d3fc054a1363d7c10359f1ed42d31a3939fbc4833e24"
)

func revisionPin(t *testing.T, raw string) [32]byte {
	t.Helper()
	data, err := hex.DecodeString(raw)
	if err != nil || len(data) != 32 {
		t.Fatal("invalid fixture digest")
	}
	return [32]byte(data)
}

func TestBuildV2Arguments(t *testing.T) {
	args := []string{"/init", "bunker-build-v2", strings.Repeat("cd", 32), launchRevision}
	if rev, err := bootRevision(args); err != nil || rev != revisionPin(t, launchRevision) {
		t.Fatal("wrong revision extracted", err)
	}
	reject := func(raw []string) {
		t.Helper()
		if result, err := bootRevision(raw); err != errInput || result != [32]byte{} {
			t.Fatal("invalid boot arguments accepted")
		}
	}
	for i := 0; i < len(args); i++ {
		reject(args[:i])
	}
	reject(append(slices.Clone(args), "extra"))
	reject([]string{"", args[1], args[2], args[3]})
	reject([]string{args[0], "bunker-build-v1", args[2], args[3]})
	for _, pos := range []int{2, 3} {
		s := args[pos]
		for _, invalid := range []string{"", s[:63], s + "0", s + "00", " " + s[1:], s[:63] + "\n", "z" + s[1:], strings.ToUpper(s), strings.Repeat("0", 64)} {
			bad := slices.Clone(args)
			bad[pos] = invalid
			reject(bad)
		}
	}
}

func revisionTree(t *testing.T, edits map[string][]byte) string {
	t.Helper()
	root := t.TempDir()
	for name := range sources {
		data, ok := edits[name]
		if !ok {
			data = recipeFile(t, name)
		}
		path := filepath.Join(root, name)
		checked(t, os.MkdirAll(filepath.Dir(path), 0755))
		checked(t, os.WriteFile(path, data, 0600))
	}
	return root
}

// Fixed vectors generated independently with a byte-level Python CBOR
// encoder over the reviewed tree in the host's file-pin order. The launch
// case includes the same public index.rs edit used by TestMacBuilderRefusal.
func TestSourceRevisionBinding(t *testing.T) {
	original := revisionPin(t, originalRevision)
	edited := revisionPin(t, editedRevision)
	for _, test := range []struct {
		name  string
		edits map[string][]byte
		want  [32]byte
		pass  bool
	}{
		{"original", nil, original, true},
		{"launch", map[string][]byte{indexPath: append(recipeFile(t, indexPath), []byte("\n// public author revision 2\n")...)}, revisionPin(t, launchRevision), true},
		{"both", map[string][]byte{indexPath: []byte("// index\n"), libPath: []byte("// lib\n")}, edited, true},
		{"index-mismatch", map[string][]byte{indexPath: []byte("// Index\n"), libPath: []byte("// lib\n")}, edited, false},
		{"lib-mismatch", map[string][]byte{indexPath: []byte("// index\n"), libPath: []byte("// Lib\n")}, edited, false},
		{"swap", map[string][]byte{libPath: []byte("// index\n"), indexPath: []byte("// lib\n")}, edited, false},
		{"stale", nil, edited, false},
		{"zero", nil, [32]byte{}, false},
		{"empty", map[string][]byte{libPath: nil}, revisionPin(t, "e861c18687b479e15649d639131f8549a59094579d86c56ea3610e9d03736f85"), false},
		{"nul", map[string][]byte{libPath: {0}}, revisionPin(t, "2538965b16fced87ea99444fea71a134a356786730c8453878bb6e4f78f4bba5"), false},
		{"invalid-utf8", map[string][]byte{libPath: {0xff}}, revisionPin(t, "7dfbf2e89b164f727b222608d539d8ca8e6854e0d70e39989d83603ef936fd5b"), false},
		{"key-marker", map[string][]byte{libPath: []byte("PRIVATE KEY-----")}, revisionPin(t, "fb98945a4483385d8b693079b5d72ad95925b82fb421c1e67bee7f0871a0d8b0"), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			lock, err := checkSource(revisionTree(t, test.edits), test.want)
			if test.pass {
				if err != nil || digest(lock) != lockPin {
					t.Fatal("matching source refused", err)
				}
			} else if err != errInput || lock != nil {
				t.Fatal("invalid source passed to vendor")
			}
		})
	}
}

// Check both the canonical integer-width transitions and the aggregate
// input cap with the approved index.rs replaced by n copies of the byte x.
func TestRevisionSizeVectors(t *testing.T) {
	for _, test := range []struct {
		n   int
		hex string
	}{
		{1, "38d8f9b4636b7a51a618ca0d54b05f47b8bdbdc54b1be662073813f422c7f530"},
		{23, "2bd85697b1ef1aa487430b319e0fa0719e6f0310371e98e0b992f8888681f490"},
		{24, "f355dd584a325a5f89f928863c6d31e05907a2326cab703068add2475d67aa9c"},
		{255, "613f6e79932d631438cc7eb1d16bb089e71425db06d4958aad2d71eb8fef0082"},
		{256, "c751bacf555c104237779856e80ad82357c581b8157b25a2a9a53f3219c89d36"},
		{65535, "b73bd36cc7d4ddd55734475203020fcf281bbce2cbf63d3e0029e366c2d8b12c"},
		{65536, "128d4771834b7cab9d8e22ca77ad37f4c99c0ce29dd78d6a629f3b01ac8cf705"},
		{245654, "98ae013545720b5e664eeeeb75a2cdc3ed2c796bf70f95b71f2a00a24b032c43"},
		{245655, "bc7d4cd53115d30c6afaf374e092c3d70c9570e2a1ce616a7376463e2cd12a8b"},
	} {
		t.Run(strconv.Itoa(test.n), func(t *testing.T) {
			root := revisionTree(t, map[string][]byte{indexPath: bytes.Repeat([]byte{'x'}, test.n)})
			lock, err := checkSource(root, revisionPin(t, test.hex))
			if test.n == 245655 {
				if lock != nil || err != errInput {
					t.Fatal("accepted one byte over the total budget")
				}
			} else if err != nil || digest(lock) != lockPin {
				t.Fatal("rejected correctly encoded length", err)
			}
		})
	}
}

func TestRevisionOrderAndInventory(t *testing.T) {
	var pins []sourcePin
	for name := range sources {
		data := recipeFile(t, name)
		pins = append(pins, sourcePin{name, uint32(len(data)), sha256.Sum256(data)})
	}
	want := revisionPin(t, originalRevision)
	if got, err := sourceRevision(pins); got != want || err != nil {
		t.Fatal("unexpected inventory digest", err)
	}
	slices.Reverse(pins)
	if got, err := sourceRevision(pins); got != want || err != nil {
		t.Fatal("order affected digest", err)
	}
	reject := func(in []sourcePin) {
		t.Helper()
		if got, err := sourceRevision(in); got != [32]byte{} || err != errInput {
			t.Fatal("unsafe inventory")
		}
	}
	reject(nil)
	reject(slices.Clone(pins[:11]))
	reject(append(slices.Clone(pins), pins[0]))
	for _, change := range []func(*sourcePin){
		func(p *sourcePin) { p.path = pins[1].path },
		func(p *sourcePin) { p.path = "../Cargo.lock" },
		func(p *sourcePin) { p.size = 0 },
		func(p *sourcePin) { p.size = ^uint32(0) },
	} {
		bad := slices.Clone(pins)
		change(&bad[0])
		reject(bad)
	}
}
