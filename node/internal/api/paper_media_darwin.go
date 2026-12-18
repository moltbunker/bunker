package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"bunker.local/node/internal/build"
	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

// PaperCompilerMedia reads only the pinned inventory. The caller must
// independently measure or verify every listed file before trusting it.
func PaperCompilerMedia(ctx context.Context, m *v1.BuilderMedia) (build.CompilerMedia, error) {
	var zero build.CompilerMedia
	if rpc.CheckPaperRequest(&v1.MeasureBuilderRequest{Header: &v1.Header{}, Media: m}) != nil {
		return zero, invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, err := vmimage.ReadPinned(ctx, filepath.Join(m.Root, "tools.list"), [32]byte(m.Inventory), 768<<10)
	if err != nil || len(raw) == 0 || raw[len(raw)-1] != '\n' || bytes.Count(raw, []byte{'\n'}) > 2048 {
		return zero, invalid
	}
	media := build.CompilerMedia{Root: m.Root, Kernel: [32]byte(m.Kernel), Base: [32]byte(m.Base), Host: [32]byte(m.Host)}
	previous := ""
	for _, line := range strings.Split(string(raw[:len(raw)-1]), "\n") {
		fields := strings.SplitN(line, " ", 4)
		if len(fields) != 4 || len(fields[0]) != 64 || (fields[2] != "x" && fields[2] != "r") ||
			fields[3] <= previous || len(fields[3]) > 240 || strings.ContainsAny(fields[3], " \t\r\x00") {
			return zero, invalid
		}
		pin, err := hex.DecodeString(fields[0])
		if err != nil || hex.EncodeToString(pin) != fields[0] || [32]byte(pin) == [32]byte{} {
			return zero, invalid
		}
		n, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil || n == 0 || n > 256<<20 || strconv.FormatUint(n, 10) != fields[1] {
			return zero, invalid
		}
		media.Files = append(media.Files, vmimage.ToolFile{Name: fields[3], Bytes: int64(n), Digest: [32]byte(pin), Executable: fields[2] == "x"})
		previous = fields[3]
	}
	return media, nil
}

func (c *control) MeasureBuilder(ctx context.Context, q *v1.MeasureBuilderRequest) (*v1.BuilderMeasurement, error) {
	if err := c.paperAccess(ctx, q); err != nil {
		return nil, err
	}
	if err := c.paperAuthoring(true); err != nil {
		return nil, err
	}
	m, err := PaperCompilerMedia(ctx, q.Media)
	if err != nil {
		return nil, invalid
	}
	image, tools, err := build.ReviewCompilerMedia(ctx, m.Root, m.Kernel, m.Base, m.Host, m.Files)
	if err != nil || ctx.Err() != nil {
		return nil, invalid
	}
	return &v1.BuilderMeasurement{Image: image[:], Toolchain: tools[:], Files: uint32(len(m.Files))}, nil
}
