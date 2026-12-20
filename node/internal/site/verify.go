package site

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
)

// Fetch returns exactly length bytes at the given absolute offset in the
// packed asset stream. A reader can be called concurrently by the HTTP server.
type Fetch func(ctx context.Context, offset int64, length int) ([]byte, error)

func Verify(ctx context.Context, m Manifest, fetch Fetch) error {
	if !m.valid() || len(m.Bytes()) > MaxManifest || fetch == nil {
		return ErrManifest
	}
	var offset int64
	for _, f := range m.Files {
		if err := readInto(ctx, fetch, offset, f, 0, f.Size, io.Discard); err != nil {
			return err
		}
		offset += f.Size
	}
	return ctx.Err()
}

// Fetch the complete chunks covering [start,end), even for a byte range.
// Validate every chunk before copying and check the whole digest as well
// whenever all bytes of the file were requested.
func readInto(ctx context.Context, fetch Fetch, offset int64, f File, start, end int64, w io.Writer) error {
	h := sha256.New()
	for pos := start / ChunkSize * ChunkSize; pos < end; pos += ChunkSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(int64(ChunkSize), f.Size-pos)
		p, err := fetch(ctx, offset+pos, int(n))
		if err != nil {
			return fmt.Errorf("read website chunk: %w", err)
		}
		if int64(len(p)) != n || checksum(p) != f.Chunks[pos/ChunkSize] {
			return ErrIntegrity
		}
		if start == 0 && end == f.Size {
			h.Write(p)
		}
		b := p[max(0, start-pos):min(n, end-pos)]
		if written, err := w.Write(b); err != nil {
			return fmt.Errorf("buffer website chunk: %w", err)
		} else if written != len(b) {
			return io.ErrShortWrite
		}
	}
	if start == 0 && end == f.Size && hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return ErrIntegrity
	}
	return ctx.Err()
}
