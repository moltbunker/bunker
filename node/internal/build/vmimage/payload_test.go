package vmimage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func inventory() (map[string][]byte, map[string][]byte) {
	files := map[string][]byte{"Cargo.lock": []byte("lock"), "Cargo.toml": []byte("manifest")}
	for i := range 10 {
		files[fmt.Sprintf("sdk/rust/demo-%d/src/file_%d.rs", i%2, i)] = bytes.Repeat([]byte{byte(i)}, i+1)
	}
	crates := make(map[string][]byte)
	for i := range 34 {
		crates[crateFile(i)] = []byte{0, 255, byte(i)}
	}
	return files, crates
}

func crateFile(i int) string { return fmt.Sprintf("demo-crate-%d.1.0.crate", i) }

func pack(t *testing.T, files, crates map[string][]byte) []byte {
	t.Helper()
	data, err := Payload(t.Context(), files, crates)
	if err != nil || len(data) == 0 || len(data) > 5<<20 || len(data)%4 != 0 {
		t.Fatalf("invalid archive length %d, err %v", len(data), err)
	}
	return data
}

func reject(t *testing.T, files, crates map[string][]byte) {
	t.Helper()
	if got, err := Payload(t.Context(), files, crates); got != nil || !errors.Is(err, errPayload) {
		t.Fatalf("accepted unsafe inventory, err %v", err)
	}
}

// Parse independently of the writer. Compare every field, including device
// metadata, full path names, link counts and zero padding, without extraction.
func verify(t *testing.T, data []byte, files, crates map[string][]byte) []string {
	t.Helper()
	want := make(map[string][]byte)
	for base, inputs := range map[string]map[string][]byte{"source": files, "crates": crates} {
		for key, body := range inputs {
			name := base + "/" + key
			want[name] = body
			for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
				want[dir] = nil
			}
		}
	}
	names := make([]string, 0, len(want))
	for key := range want {
		names = append(names, key)
	}
	slices.Sort(names)
	read := func(n int) []byte {
		t.Helper()
		if n > len(data) {
			t.Fatal("truncated archive")
		}
		part := data[:n]
		data = data[n:]
		return part
	}
	pad := func() {
		t.Helper()
		for len(data)%4 != 0 {
			if read(1)[0] != 0 {
				t.Fatal("nonzero alignment padding")
			}
		}
	}
	for i, name := range append(names, "TRAILER!!!") {
		if string(read(6)) != "070701" {
			t.Fatal("bad newc magic")
		}
		body := want[name]
		ino, mode, links := i+1, 0o100444, 1
		if name == "TRAILER!!!" {
			ino, mode = 0, 0
		} else if body == nil {
			mode, links = 0o040755, 2
		}
		for field, value := range []int{ino, mode, 0, 0, links, 0, len(body), 0, 0, 0, 0, len(name) + 1, 0} {
			got, err := strconv.ParseUint(string(read(8)), 16, 32)
			if err != nil || got != uint64(value) {
				t.Fatalf("entry %q field %d = %d, want %d", name, field, got, value)
			}
		}
		if string(read(len(name)+1)) != name+"\x00" {
			t.Fatal("unexpected archive path", name)
		}
		pad()
		if !bytes.Equal(read(len(body)), body) {
			t.Fatal("altered file", name)
		}
		pad()
	}
	if len(data) != 0 {
		t.Fatal("extra data after trailer")
	}
	return names
}

func TestPayload(t *testing.T) {
	files, crates := inventory()
	data := pack(t, files, crates)
	verify(t, data, files, crates)
	for range 12 {
		if !bytes.Equal(data, pack(t, files, crates)) {
			t.Fatal("archive depends on map order")
		}
	}
	frozen := bytes.Clone(data)
	files["Cargo.lock"][0] ^= 1
	crates[crateFile(0)][1] ^= 1
	if !bytes.Equal(frozen, data) {
		t.Fatal("archive aliases inputs")
	}
}

func TestPayloadDarwinReader(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS system cpio reader")
	}
	files, crates := inventory()
	data := pack(t, files, crates)
	names := verify(t, data, files, crates)
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, "/usr/bin/cpio", "-it")
	cmd.Stdin = bytes.NewReader(data)
	cmd.Env = []string{"LC_ALL=C"}
	list, err := cmd.Output()
	if err != nil || string(list) != strings.Join(names, "\n")+"\n" {
		t.Fatalf("system cpio rejected archive or listed wrong paths, err %v", err)
	}
}

func TestPayloadRejectPaths(t *testing.T) {
	for _, name := range []string{"", "..", ".", "/init", "a//b", "a/../init", "./init", "a/", "a/./b", "a\\b", "a\x00b", "a\nb", "sdk/\xff", "é", "a:.rs", "-x", ".cargo/config.toml", "TRAILER!!!", strings.Repeat("a", 129),
		"cargo.TOML", "SDK/rust/other.rs", "sdk", "sdk/rust/demo-0/src", "Cargo.toml/test.rs", "CARGO.toml/test.rs"} {
		t.Run("source-"+strconv.QuoteToASCII(name), func(t *testing.T) {
			files, crates := inventory()
			delete(files, "Cargo.lock")
			files[name] = []byte("x")
			reject(t, files, crates)
		})
	}
	for _, name := range []string{"", "/a-1.0.0.crate", "a/b-1.0.0.crate", "../x-1.0.0.crate", "x-1.0.crate", "x-1.0.0.crate\x00", "x-1.0.0.crate\n", "a-1.0.0.CRATE", "a-1.0.0.tar", "demo-CRATE-1.1.0.crate", strings.Repeat("b", 129) + "-1.0.0.crate"} {
		t.Run("crate-"+strconv.QuoteToASCII(name), func(t *testing.T) {
			files, crates := inventory()
			delete(crates, crateFile(0))
			crates[name] = []byte("x")
			reject(t, files, crates)
		})
	}
}

func TestPayloadBounds(t *testing.T) {
	files, crates := inventory()
	reject(t, nil, crates)
	reject(t, files, nil)
	files["extra"] = []byte("x")
	reject(t, files, crates)
	delete(files, "extra")
	crates[crateFile(34)] = []byte("x")
	reject(t, files, crates)
	delete(crates, crateFile(34))
	files["Cargo.lock"] = nil
	reject(t, files, crates)
	delete(files, "Cargo.lock")
	room := 256 << 10
	for _, b := range files {
		room -= len(b)
	}
	long := strings.Repeat("a/", 63) + "rs"
	files[long] = make([]byte, room+1)
	reject(t, files, crates)
	files[long] = files[long][:room]
	crates[crateFile(0)] = []byte{}
	reject(t, files, crates)
	crates[crateFile(0)] = make([]byte, (512<<10)+1)
	reject(t, files, crates)
	for i := range 8 {
		crates[crateFile(i)] = make([]byte, 512<<10)
	}
	reject(t, files, crates)
	crates[crateFile(0)] = crates[crateFile(0)][:512<<10-26*3]
	data := pack(t, files, crates)
	verify(t, data, files, crates)
}

func TestPayloadCancellation(t *testing.T) {
	files, crates := inventory()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if data, err := Payload(ctx, files, crates); data != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled job encoded", err)
	}
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()
	if data, err := Payload(expired, files, crates); data != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired job encoded", err)
	}
}
