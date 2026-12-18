//go:build linux && arm64

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"unicode/utf8"
)

func init() { goCompiler = tinyGoBuild }

const tinyGoUID = 1004
const tinyGoProject = "bunker.local/agent"

// The compiler sees one pinned, dependency-free GOPATH package. It cannot
// select a module, overlay, build script, target file or compiler flag from
// the supplied source. The offline guest still treats its output as hostile.
func tinyGoBuild(ctx context.Context) ([]byte, string) {
	const work = "/tmp/tinygo"
	source := read("/agent.go", 0, 64<<10)
	if !tinyGoSource(source) {
		return nil, "tinygo-source"
	}
	if os.WriteFile("/project/src/"+tinyGoProject+"/agent.go", source, 0444) != nil {
		return nil, "tinygo-workdir"
	}
	env := []string{
		"PATH=/tinygo/bin:/go/bin", "TINYGOROOT=/tinygo", "GOROOT=/go", "GOPATH=/project",
		"GOCACHE=" + work + "/cache", "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local",
		"GO111MODULE=off", "GOPROXY=off", "GOSUMDB=off", "GOTELEMETRY=off",
		"GOMAXPROCS=2", "GOFLAGS=-p=1 -buildvcs=false", "LD_LIBRARY_PATH=/lib",
	}
	if failure := runTool(ctx, tinyGoUID, "tinygo", env, "/tinygo/bin/tinygo", "build",
		"-target=wasm-unknown", "-gc=none", "-scheduler=none", "-panic=trap",
		"-no-debug", "-opt=z", "-p=1", "-o=result.wasm", tinyGoProject); failure != "" {
		return nil, failure
	}
	module := read(work+"/result.wasm", tinyGoUID, 2<<20)
	return tinyGoCore(module)
}

// Exclude imports with initialization side effects, package initialization,
// compiler directives and name collisions with the fixed ABI buffers.
func tinyGoSource(src []byte) bool {
	file, err := parser.ParseFile(token.NewFileSet(), "agent.go", src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil || file.Name.Name != "main" || len(file.Imports) > 1 {
		return false
	}
	for _, spec := range file.Imports {
		if spec.Name != nil || spec.Path.Value != `"math/bits"` {
			return false
		}
	}
	for _, group := range file.Comments {
		for _, comment := range group.List {
			text := strings.TrimSpace(comment.Text[2:])
			for _, prefix := range []string{"go:", "export", "line ", "+build", "#"} {
				if strings.HasPrefix(text, prefix) {
					return false
				}
			}
		}
	}
	// A top-level declaration also shadows builtins in adapter.go.
	reserved := func(name string) bool {
		switch name {
		case "main", "init", "panic", "len", "nil", "byte", "uint32", "uint64", "uintptr", "int":
			return true
		}
		return false
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body == nil || reserved(d.Name.Name) {
				return false
			}
		case *ast.GenDecl:
			if d.Tok == token.VAR {
				return false
			}
			for _, spec := range d.Specs {
				switch v := spec.(type) {
				case *ast.TypeSpec:
					if reserved(v.Name.Name) {
						return false
					}
				case *ast.ValueSpec:
					for _, id := range v.Names {
						if reserved(id.Name) {
							return false
						}
					}
				}
			}
		}
	}
	valid := true
	ast.Inspect(file, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && strings.HasPrefix(id.Name, "bunker") {
			valid = false
		}
		return valid
	})
	return valid
}

// The TinyGo wasm-unknown reactor expects a one-time _initialize call.
// The agent ABI has no start entry. Run initialization inside the first
// canonical allocation, which always precedes dispatch of the nonempty ID.
// This keeps startup metered and never requires a WASI environment.
type tinyGoABI struct {
	alloc, initialize uint64
	ready             byte
	counts            [4]uint64 // functions, tables, memories, globals before adding the guard
}

func tinyGoCore(module []byte) ([]byte, string) {
	if !bytes.HasPrefix(module, []byte("\x00asm\x01\x00\x00\x00")) {
		return nil, "tinygo-output"
	}
	out := append([]byte(nil), module[:8]...)
	var abi tinyGoABI
	var global, exported, code bool
	for rest := module[8:]; len(rest) > 0; {
		id := rest[0]
		size, n := binary.Uvarint(rest[1:])
		if n <= 0 || n > 5 || size > uint64(len(rest)-1-n) {
			return nil, "tinygo-output"
		}
		end := 1 + n + int(size)
		body := rest[1+n : end]
		rest = rest[end:]
		if id >= 3 && id <= 6 {
			count, n := binary.Uvarint(body)
			if n <= 0 || n > 5 || count > 1024 {
				return nil, "tinygo-abi"
			}
			abi.counts[id-3] = count
		}
		switch id {
		case 0:
			continue // compiler metadata
		case 2:
			if !bytes.Equal(body, []byte{0}) {
				return nil, "tinygo-abi"
			}
		case 6:
			if global || len(body) == 0 || body[0] >= 127 {
				return nil, "tinygo-abi"
			}
			global = true
			abi.ready = body[0]
			body = append([]byte{abi.ready + 1}, body[1:]...)
			body = append(body, 0x7f, 1, 0x41, 0, 0x0b) // (global (mut i32) (i32.const 0))
		case 7:
			if exported || len(body) > 8192 {
				return nil, "tinygo-abi"
			}
			if !global {
				out = append(out, 6, 6, 1, 0x7f, 1, 0x41, 0, 0x0b)
			}
			body = abi.exports(body)
			if body == nil {
				return nil, "tinygo-abi"
			}
			exported = true
		case 8:
			return nil, "tinygo-abi"
		case 10:
			if !exported || code {
				return nil, "tinygo-abi"
			}
			body = abi.initializeAllocator(body)
			if body == nil {
				return nil, "tinygo-abi"
			}
			code = true
		}
		out = binary.AppendUvarint(append(out, id), uint64(len(body)))
		out = append(out, body...)
	}
	if !code || len(out) > 2<<20 {
		return nil, "tinygo-abi"
	}
	return out, ""
}

// Publish only the canonical surface. Auxiliary compiler exports stay
// private, including _initialize, which is called by index from the guard.
func (abi *tinyGoABI) exports(body []byte) []byte {
	const handler = "moltbunker:runtime/handler@0.1.0#handle"
	count, n := binary.Uvarint(body)
	if n <= 0 || n > 5 || count < 5 || count > 16 {
		return nil
	}
	body = body[n:]
	out := []byte{4}
	seen := make(map[string]bool)
	for i := uint64(0); i < count; i++ {
		size, n := binary.Uvarint(body)
		if n <= 0 || n > 5 || size >= uint64(len(body)-n) {
			return nil
		}
		k := n + int(size)
		name, kind := string(body[n:k]), body[k]
		index, m := binary.Uvarint(body[k+1:])
		if m <= 0 || m > 5 || int(kind) >= len(abi.counts) || index >= abi.counts[kind] ||
			!utf8.ValidString(name) || seen[name] {
			return nil
		}
		seen[name] = true
		body = body[k+1+m:]
		switch name {
		case "memory":
			if kind != 2 {
				return nil
			}
		case "bunker_alloc":
			abi.alloc, name = index, "cabi_realloc"
		case "bunker_handle":
			name = handler
		case "bunker_post":
			name = "cabi_post_" + handler
		case "_initialize":
			if kind != 0 {
				return nil
			}
			abi.initialize = index
			continue
		default:
			continue
		}
		if name != "memory" && kind != 0 {
			return nil
		}
		out = append(out, byte(len(name)))
		out = append(out, name...)
		out = binary.AppendUvarint(append(out, kind), index)
	}
	if len(body) != 0 || !seen["memory"] || !seen["bunker_alloc"] || !seen["bunker_handle"] ||
		!seen["bunker_post"] || !seen["_initialize"] || abi.alloc == abi.initialize {
		return nil
	}
	return out
}

func (abi tinyGoABI) initializeAllocator(code []byte) []byte {
	// No imports are admitted, so function and body indices agree.
	count, n := binary.Uvarint(code)
	if n <= 0 || n > 5 || abi.alloc >= count || abi.initialize >= count {
		return nil
	}
	rest := code[n:]
	for i := uint64(0); i <= abi.alloc; i++ {
		size, n := binary.Uvarint(rest)
		if n <= 0 || n > 5 || size > uint64(len(rest)-n) {
			return nil
		}
		end := n + int(size)
		if i != abi.alloc {
			rest = rest[end:]
			continue
		}
		body := rest[n:end]
		locals, start := binary.Uvarint(body)
		if start <= 0 || start > 5 || locals > 1024 {
			return nil
		}
		for j := uint64(0); j < locals; j++ {
			_, n := binary.Uvarint(body[start:])
			if n <= 0 || n > 5 || start+n >= len(body) {
				return nil
			}
			start += n + 1 // count and one numeric value type
		}
		// global.get ready; i32.eqz; if; call _initialize; mark ready; end
		guard := binary.AppendUvarint([]byte{0x23, abi.ready, 0x45, 0x04, 0x40, 0x10}, abi.initialize)
		guard = append(guard, 0x41, 1, 0x24, abi.ready, 0x0b)
		out := append([]byte(nil), code[:len(code)-len(rest)]...)
		out = binary.AppendUvarint(out, size+uint64(len(guard)))
		out = append(out, body[:start]...)
		out = append(out, guard...)
		return append(out, rest[n+start:]...)
	}
	return nil
}
