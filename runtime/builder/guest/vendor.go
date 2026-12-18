package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxArchive = 512 << 10
	maxBundle  = 4 << 20
	maxTar     = 8 << 20
	maxFile    = 512 << 10
	hashFile   = ".cargo-checksum.json"
)

// This pattern only reads an authenticated, fixed Cargo.lock. It must
// never serve as a general parser for a lock selected by the author.
var locked = regexp.MustCompile(`(?m)^name = "([a-z0-9_-]+)"
version = "([0-9]+\.[0-9]+\.[0-9]+)"
source = "registry\+https://github\.com/rust-lang/crates\.io-index"
checksum = "([0-9a-f]{64})"$`)

var safeName = regexp.MustCompile(`^[a-zA-Z0-9._@/-]+$`)

type checksum struct {
	Package string            `json:"package"`
	Files   map[string]string `json:"files"`
}

type allowance struct {
	compressed, expanded, entries int
}

func writeNew(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0444)
	if err != nil {
		return errInput
	}
	_, err = f.Write(data)
	if f.Close() != nil || err != nil {
		return errInput
	}
	return nil
}

func unpack(ctx context.Context, root, crate, pin string, raw []byte, remaining *allowance) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !fs.ValidPath(crate) || strings.Contains(crate, "/") || !safeName.MatchString(crate) ||
		len(raw) > min(maxArchive, remaining.compressed) || digest(raw) != pin {
		return errInput
	}
	remaining.compressed -= len(raw)
	input := bytes.NewReader(raw)
	z, err := gzip.NewReader(input)
	if err != nil {
		return errInput
	}
	z.Multistream(false)
	limit := min(maxTar, remaining.expanded)
	data, err := io.ReadAll(io.LimitReader(z, int64(limit)+1))
	if z.Close() != nil || err != nil || input.Len() != 0 || len(data) > limit ||
		len(data) < 1024 || len(data)%512 != 0 || !bytes.Equal(data[len(data)-1024:], make([]byte, 1024)) {
		return errInput
	}
	remaining.expanded -= len(data)
	source := bytes.NewReader(data)
	archive := tar.NewReader(source)
	dir := filepath.Join(root, crate)
	if os.Mkdir(dir, 0755) != nil {
		return errInput
	}
	sums := checksum{Package: pin, Files: make(map[string]string)}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil || h.Typeflag != tar.TypeReg || h.Linkname != "" || len(h.PAXRecords) > 0 ||
			h.Mode & ^int64(0755) != 0 || h.Size < 0 || h.Size > maxFile ||
			len(sums.Files) >= 1024 || remaining.entries <= 0 {
			return errInput
		}
		remaining.entries--
		name, ok := strings.CutPrefix(h.Name, crate+"/")
		if !ok || !fs.ValidPath(name) || name == "." || len(name) > 192 ||
			strings.Count(name, "/") > 10 || !safeName.MatchString(name) ||
			name == hashFile || sums.Files[name] != "" {
			return errInput
		}
		content, err := io.ReadAll(io.LimitReader(archive, h.Size+1))
		if err != nil || int64(len(content)) != h.Size {
			return errInput
		}
		// The root was created by this process and no symlink, hard link
		// or existing directory tree is ever imported from an archive.
		path := filepath.Join(dir, name)
		if os.MkdirAll(filepath.Dir(path), 0755) != nil || writeNew(path, content) != nil {
			return errInput
		}
		sums.Files[name] = digest(content)
	}
	if sums.Files["Cargo.toml"] == "" || len(bytes.Trim(data[len(data)-source.Len():], "\x00")) != 0 {
		return errInput
	}
	encoded, err := json.Marshal(sums)
	if err != nil {
		return errInput
	}
	return writeNew(filepath.Join(dir, hashFile), encoded)
}

func vendor(ctx context.Context, root, cache string, lock []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if digest(lock) != lockPin {
		return errInput
	}
	pins := locked.FindAllSubmatch(lock, 35)
	if len(pins) != 34 || os.Mkdir(root, 0755) != nil {
		return errInput
	}
	remaining := allowance{compressed: maxBundle, expanded: 32 << 20, entries: 4096}
	for _, pin := range pins {
		name := string(pin[1]) + "-" + string(pin[2])
		raw, err := readFile(filepath.Join(cache, name+".crate"), os.Geteuid(), maxArchive, "")
		if err != nil {
			return errInput
		}
		if err := unpack(ctx, root, name, string(pin[3]), raw, &remaining); err != nil {
			return err
		}
	}
	return nil
}
