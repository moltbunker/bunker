//go:build darwin

package vmimage

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	MaxToolArchive  = 288 << 20
	maxToolExpanded = 768 << 20
	maxToolEntries  = 2048
)

// ReadRecipeImage keeps the larger toolchain ceiling separate from general
// builder inputs. The compiler host already reserves 512 MiB of local storage.
func ReadRecipeImage(ctx context.Context, directory, language string, pin [32]byte) ([]byte, error) {
	limit := RecipeImageLimit(language)
	if limit == 0 || language == "c" {
		return nil, ErrMeasurement
	}
	return readPinned(ctx, filepath.Join(directory, language+".cpio.gz"), pin, limit)
}

// ToolFile names a public, non-executable cache file relative to an
// operator-supplied root. It receives its guest mode only inside the archive.
type ToolFile struct {
	Name       string
	Bytes      int64
	Digest     [32]byte
	Executable bool
}

var toolPath = regexp.MustCompile(`^(opt/rust|usr/bin|usr/lib|lib|bin)/[a-zA-Z0-9_+./-]+$`)

type toolInventory map[string]ToolFile

// Only fixed tool roots. All parents are synthesized, never walked to
// discover files. No device, link, author file or guest init may be supplied.
func toolInventoryEntries(files []ToolFile) (toolInventory, error) {
	if len(files) == 0 || len(files) > maxToolEntries {
		return nil, ErrMeasurement
	}
	entries := toolInventory{}
	remaining := int64(maxToolExpanded)
	for _, f := range files {
		if len(f.Name) > 240 || !toolPath.MatchString(f.Name) || path.Clean(f.Name) != f.Name ||
			f.Bytes <= 0 || f.Bytes > maxToolFile || f.Digest == ([32]byte{}) || f.Bytes > remaining {
			return nil, ErrMeasurement
		}
		if _, ok := entries[f.Name]; ok {
			return nil, ErrMeasurement
		}
		entries[f.Name] = f
		remaining -= f.Bytes
		for parent := path.Dir(f.Name); parent != "."; parent = path.Dir(parent) {
			if prev, ok := entries[parent]; ok {
				if prev.Bytes != 0 {
					return nil, ErrMeasurement
				}
				break
			}
			entries[parent] = ToolFile{Name: parent}
		}
		if len(entries) > maxToolEntries {
			return nil, ErrMeasurement
		}
	}
	for _, name := range []string{"opt/rust/bin/cargo", "opt/rust/bin/rustc", "usr/bin/cc", "usr/bin/ld", "opt/rust/lib/rustlib/aarch64-unknown-linux-gnu/bin/rust-lld"} {
		if !entries[name].Executable {
			return nil, ErrMeasurement
		}
	}
	for _, target := range []string{"aarch64-unknown-linux-gnu", "wasm32-unknown-unknown"} {
		dir := "opt/rust/lib/rustlib/" + target + "/lib"
		found := false
		for name, f := range entries {
			if f.Bytes > 0 && !f.Executable && path.Dir(name) == dir && strings.HasPrefix(path.Base(name), "libstd-") && strings.HasSuffix(name, ".rlib") {
				found = true
				break
			}
		}
		if !found {
			return nil, ErrMeasurement
		}
	}
	return entries, nil
}

type compressedTools struct{ bytes.Buffer }

func (w *compressedTools) Write(p []byte) (int, error) {
	if len(p) > MaxToolArchive-w.Len() {
		return 0, ErrMeasurement
	}
	return w.Buffer.Write(p)
}

func arm64ELF(data []byte) bool {
	if len(data) < 64 || string(data[:7]) != "\x7fELF\x02\x01\x01" {
		return false
	}
	kind := binary.LittleEndian.Uint16(data[16:])
	return (kind == 2 || kind == 3) && binary.LittleEndian.Uint16(data[18:]) == 183
}

// ToolArchive produces a single gzip member aligned for the following
// public input archive. Callers must verify the returned digest against
// the approved environment before the image can be staged.
func ToolArchive(ctx context.Context, root string, files []ToolFile) ([]byte, [32]byte, error) {
	var zero [32]byte
	if err := ctx.Err(); err != nil {
		return nil, zero, err
	}
	if !filepath.IsAbs(root) || root == "/" || filepath.Clean(root) != root {
		return nil, zero, ErrMeasurement
	}
	entries, err := toolInventoryEntries(files)
	if err != nil {
		return nil, zero, err
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	slices.Sort(names)
	out := new(compressedTools)
	gz, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if err != nil {
		return nil, zero, ErrMeasurement
	}
	left := maxToolExpanded
	names = append(names, "TRAILER!!!")
	for i, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, zero, err
		}
		f := entries[name]
		e := entry{name: name, mode: directoryMode}
		ino := uint32(i + 1)
		if name == "TRAILER!!!" {
			ino = 0
			e.mode = 0
		}
		if f.Bytes != 0 {
			data, err := readPinned(ctx, filepath.Join(root, name), f.Digest, f.Bytes)
			if err != nil {
				return nil, zero, err
			}
			if int64(len(data)) != f.Bytes || f.Executable && !arm64ELF(data) {
				return nil, zero, ErrMeasurement
			}
			e.data = data
			e.mode = fileMode
			if f.Executable {
				e.mode = 0o100555
			}
		}
		left -= e.size()
		if left < 0 {
			return nil, zero, ErrMeasurement
		}
		header := e.appendHeader(make([]byte, 0, align(headerBytes+len(name)+1)), ino)
		if _, err := gz.Write(header); err != nil {
			return nil, zero, ErrMeasurement
		}
		for chunk := range slices.Chunk(e.data, 64<<10) {
			if err := ctx.Err(); err != nil {
				return nil, zero, err
			}
			if _, err := gz.Write(chunk); err != nil {
				return nil, zero, ErrMeasurement
			}
		}
		var pad [3]byte
		if _, err := gz.Write(pad[:align(len(e.data))-len(e.data)]); err != nil {
			return nil, zero, ErrMeasurement
		}
	}
	if gz.Close() != nil {
		return nil, zero, ErrMeasurement
	}
	var pad [3]byte
	if _, err = out.Write(pad[:align(out.Len())-out.Len()]); err != nil {
		return nil, zero, err
	}
	sum := sha256.Sum256(out.Bytes())
	if err := ctx.Err(); err != nil {
		return nil, zero, err
	}
	return out.Bytes(), sum, nil
}
