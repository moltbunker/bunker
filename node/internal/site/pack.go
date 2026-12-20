//go:build linux || (darwin && cgo)

package site

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"bunker.local/node/internal/privatefs"
	"golang.org/x/sys/unix"
)

// Pack writes a sorted, uncompressed stream of public assets. Keep the output
// outside dir. If any check fails, the caller must discard the partial output.
func Pack(ctx context.Context, dir string, data io.Writer) (Manifest, error) {
	if dir == "" || data == nil {
		return Manifest{}, ErrFolder
	}
	root, err := filepath.Abs(dir)
	if err != nil || root == "/" {
		return Manifest{}, ErrFolder
	}
	entries, err := scan(ctx, root)
	if err != nil {
		return Manifest{}, err
	}
	index := make(map[string]int, len(entries))
	for i, e := range entries {
		index[e.name] = i
	}
	if _, ok := index["index.html"]; !ok {
		return Manifest{}, ErrFolder
	}
	m := Manifest{Version: version}
	scratch := make([]byte, ChunkSize)
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return Manifest{}, err
		}
		record, err := e.write(ctx, root, data, scratch, index)
		if err != nil {
			return Manifest{}, err
		}
		m.Files = append(m.Files, record)
	}
	if len(m.Bytes()) > MaxManifest {
		return Manifest{}, ErrLimit
	}
	// Catch replacement of a file already visited while packing a later one.
	final, err := scan(ctx, root)
	if err != nil {
		return Manifest{}, err
	}
	if !slices.EqualFunc(entries, final, func(a, b entry) bool { return a.name == b.name && a.matches(b.stat) }) {
		return Manifest{}, ErrIntegrity
	}
	return m, nil
}

type entry struct {
	name string
	stat unix.Stat_t
}

func (e entry) matches(st unix.Stat_t) bool {
	return st.Dev == e.stat.Dev && st.Ino == e.stat.Ino && st.Mode == e.stat.Mode &&
		st.Nlink == 1 && st.Size == e.stat.Size && st.Mtim == e.stat.Mtim && st.Ctim == e.stat.Ctim
}

// Read bounded batches and check entries without following them. Both opens
// reject links in any ancestor, including directories replaced mid-scan.
func scan(ctx context.Context, root string) ([]entry, error) {
	var files []entry
	var total int64
	var dirs int
	var visit func(string) error
	visit = func(prefix string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		dirs++
		if dirs > maxFiles {
			return ErrLimit
		}
		fd, err := privatefs.OpenDir(filepath.Join(root, prefix))
		if err != nil {
			return ErrFolder
		}
		d := os.NewFile(uintptr(fd), "site")
		defer d.Close()
		for {
			names, err := d.Readdirnames(64)
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return ErrFolder
			}
			for _, base := range names {
				if err := ctx.Err(); err != nil {
					return err
				}
				name := prefix + base
				var st unix.Stat_t
				if unix.Fstatat(fd, base, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
					return ErrAsset
				}
				switch st.Mode & unix.S_IFMT {
				case unix.S_IFDIR:
					if !publicPath(name) {
						return ErrAsset
					}
					if err := visit(name + "/"); err != nil {
						return err
					}
				case unix.S_IFREG:
					if st.Nlink != 1 {
						return ErrAsset
					}
					// Finder metadata is never read, packed or served.
					if base == ".DS_Store" {
						continue
					}
					if !asset(name) {
						return ErrAsset
					}
					if len(files) >= maxFiles || st.Size < 0 || st.Size > MaxSize-total {
						return ErrLimit
					}
					if st.Size == 0 && htmlPage(name) {
						return ErrLinks
					}
					files = append(files, entry{name, st})
					total += st.Size
				default:
					return ErrAsset
				}
			}
		}
	}
	if err := visit(""); err != nil {
		return nil, err
	}
	slices.SortFunc(files, func(a, b entry) int { return strings.Compare(a.name, b.name) })
	return files, nil
}

func (e entry) write(ctx context.Context, root string, data io.Writer, scratch []byte, index map[string]int) (File, error) {
	f, err := privatefs.OpenFile(filepath.Join(root, e.name))
	if err != nil {
		return File{}, ErrAsset
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || !e.matches(st) {
		return File{}, ErrIntegrity
	}
	if htmlPage(e.name) {
		if err := checkLinks(ctx, e.name, io.NewSectionReader(f, 0, st.Size), index); err != nil {
			return File{}, err
		}
	}
	record := File{Path: e.name, Size: st.Size, Chunks: []string{}}
	sum := sha256.New()
	for remaining := st.Size; remaining > 0; remaining -= ChunkSize {
		if err := ctx.Err(); err != nil {
			return File{}, err
		}
		chunk := scratch[:min(remaining, ChunkSize)]
		if _, err := io.ReadFull(f, chunk); err != nil {
			return File{}, ErrIntegrity
		}
		sum.Write(chunk)
		record.Chunks = append(record.Chunks, checksum(chunk))
		if n, err := data.Write(chunk); err != nil {
			return File{}, fmt.Errorf("write website asset: %w", err)
		} else if n != len(chunk) {
			return File{}, io.ErrShortWrite
		}
	}
	if unix.Fstat(int(f.Fd()), &st) != nil || !e.matches(st) {
		return File{}, ErrIntegrity
	}
	record.SHA256 = hex.EncodeToString(sum.Sum(nil))
	return record, nil
}
