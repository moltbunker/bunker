package main

import (
	"bytes"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunker.local/node/internal/buildinfo"
)

func TestMeasureBuilderCommand(t *testing.T) {
	startPaperNode(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return buildHex(sha256.Sum256(data))
	}
	// File headers exercise the review command without executing any inputs.
	var base bytes.Buffer
	entry := func(ino, mode, major, minor int, name, data string) {
		links := 1
		if mode == 040755 {
			links = 2
		}
		fmt.Fprintf(&base, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%s%c", ino, mode, 0, 0, links, 0, len(data), 0, 0, major, minor, len(name)+1, 0, name, 0)
		for base.Len()%4 != 0 {
			base.WriteByte(0)
		}
		base.WriteString(data)
		for base.Len()%4 != 0 {
			base.WriteByte(0)
		}
	}
	for i, name := range []string{"dev", "proc", "tmp"} {
		entry(i+1, 040755, 0, 0, name, "")
	}
	entry(4, 020600, 5, 1, "dev/console", "")
	entry(5, 020666, 1, 3, "dev/null", "")
	entry(6, 0100555, 0, 0, "init", "test")
	entry(7, 0, 0, 0, "TRAILER!!!", "")
	host := make([]byte, 32)
	binary.LittleEndian.PutUint32(host, macho.Magic64)
	binary.LittleEndian.PutUint32(host[4:], uint32(macho.CpuArm64))
	binary.LittleEndian.PutUint32(host[12:], uint32(macho.TypeExec))
	var inventory strings.Builder
	for _, name := range []string{"opt/rust/bin/cargo", "opt/rust/bin/rustc", "opt/rust/lib/rustlib/aarch64-unknown-linux-gnu/bin/rust-lld",
		"opt/rust/lib/rustlib/aarch64-unknown-linux-gnu/lib/libstd-test.rlib", "opt/rust/lib/rustlib/wasm32-unknown-unknown/lib/libstd-test.rlib", "usr/bin/cc", "usr/bin/ld"} {
		data := make([]byte, 64)
		copy(data, "\x7fELF\x02\x01\x01")
		data[16], data[18] = 3, 183
		mode := "x"
		if strings.HasSuffix(name, ".rlib") {
			mode = "r"
		}
		fmt.Fprintf(&inventory, "%s 64 %s %s\n", write(name, data), mode, name)
	}
	args := []string{"measure-builder", dir, "--kernel", write("kernel", []byte("kernel")), "--host", write("qemu-system-aarch64", host),
		"--base", write("base.cpio", base.Bytes()), "--inventory", write("tools.list", []byte(inventory.String()))}
	run := func() (string, error) {
		c := buildinfo.Command("bunker", "test")
		addBuild(c)
		var out bytes.Buffer
		c.SetOut(&out)
		c.SetArgs(args)
		err := c.ExecuteContext(t.Context())
		return out.String(), err
	}
	raw, err := run()
	var output map[string]any
	if err != nil || json.Unmarshal([]byte(raw), &output) != nil || len(output) != 4 || output["profile"] != float64(4) ||
		output["tool_files"] != float64(7) || len(fmt.Sprint(output["image_sha256"])) != 64 || len(fmt.Sprint(output["toolchain_sha256"])) != 64 ||
		output["image_sha256"] == output["toolchain_sha256"] || strings.Contains(raw, dir) {
		t.Fatal("missing or unsafe media review", err)
	}
	write("tools.list", []byte(inventory.String()+"\n"))
	if raw, err := run(); err == nil || raw != "" {
		t.Fatal("changed inventory emitted pins")
	}
}
