//go:build linux || (darwin && cgo)

// Package sitebuild assembles the fixed, import-free website reader. The
// passive segment is part of the signed, chunked artifact. Website bytes
// never enter a compiler or change the reader's instructions.
package sitebuild

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/site"
	"bunker.local/node/internal/wasmapp"
)

const (
	Profile = "local-site-v1"
	Route   = "site"
	Probe   = "manifest"
	image   = "328223abee5e1b9a3bb75e533dd56c9ba5298de8cc317437a2cbc834eb0f2844"
	kit     = "ebb5fe23ef4ec654f0e7e740c37929cccba285a9316bf1bf2f0151e6d8bea0f5"
)

//go:generate python3 -B template/generate.py
//go:embed template/site.b64
var encoded string

type reader struct {
	core       []byte // module through the start of the data section
	moduleTail []byte // componentizer's producer metadata
	suffix     []byte // WIT adapter after the core
}

func hash(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Keep the component model wrapper and executable bytes exactly as built by
// the pinned SDK. Only three length fields and the passive segment vary.
func template() (reader, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || hash(raw) != image || !bytes.HasPrefix(raw, []byte("\x00asm\x0d\x00\x01\x00\x01")) {
		return reader{}, site.ErrIntegrity
	}
	size, n := binary.Uvarint(raw[9:])
	if n <= 0 || size > uint64(len(raw)-9-n) {
		return reader{}, site.ErrIntegrity
	}
	module := raw[9+n : 9+n+int(size)]
	empty := []byte{11, 3, 1, 1, 0}
	start := bytes.LastIndex(module, empty)
	if start < 0 || hash(module[:start+len(empty)]) != kit {
		return reader{}, site.ErrIntegrity
	}
	return reader{module[:start], module[start+len(empty):], raw[9+n+int(size):]}, nil
}

func (r reader) prefix(payloadSize int) (prefix []byte, coreStart int) {
	size := binary.AppendUvarint(nil, uint64(payloadSize))
	dataLen := binary.AppendUvarint(nil, uint64(2+len(size)+payloadSize))
	moduleSize := len(r.core) + 1 + len(dataLen) + 2 + len(size) + payloadSize + len(r.moduleTail)
	prefix = binary.AppendUvarint([]byte("\x00asm\x0d\x00\x01\x00\x01"), uint64(moduleSize))
	coreStart = len(prefix)
	prefix = append(prefix, r.core...)
	prefix = append(prefix, 11)
	prefix = append(prefix, dataLen...)
	prefix = append(prefix, 1, 1)
	return append(prefix, size...), coreStart
}

type Package struct {
	Manifest  site.Manifest
	Files     []byte
	Component []byte
	Receipt   wasmapp.Receipt
}

// Fetch returns a view into an immutable snapshot. The HTTP handler must
// never reopen paths in the source directory once the release is sealed.
func (p Package) Fetch(ctx context.Context, offset int64, length int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if offset < 0 || length < 0 || offset > int64(len(p.Files))-int64(length) {
		return nil, site.ErrIntegrity
	}
	return p.Files[offset : offset+int64(length)], nil
}

func Pins(b wasmapp.Receipt) bool {
	return b.Profile == Profile && b.Route == Route && b.Builds == 2 && b.Image == image && b.Kit == kit &&
		b.Input == hash([]byte(Probe)) && b.Source == b.Expected
}

func (p Package) Record() []byte {
	// Receipt fields are strings and an integer.
	b, _ := json.Marshal(p.Receipt)
	return b
}

func receipt(manifest, core, component []byte) wasmapp.Receipt {
	pin := hash(manifest)
	return wasmapp.Receipt{Profile: Profile, Source: pin, Kit: kit, Image: image, Route: Route,
		Input: hash([]byte(Probe)), Expected: pin, Core: hash(core), Component: hash(component), Builds: 2}
}

// Pack independently reads the tree twice. Both the index and the entire
// resulting component must match before the build can be reviewed.
func Pack(ctx context.Context, dir string) (Package, error) {
	r, err := template()
	if err != nil {
		return Package{}, err
	}
	var out bytes.Buffer
	first, err := site.Pack(ctx, dir, &out)
	if err != nil {
		return Package{}, err
	}
	index := first.Bytes()
	pre, start := r.prefix(4 + len(index) + int(first.Size()))
	header := binary.LittleEndian.AppendUint32(pre, uint32(len(index)))
	header = append(header, index...)
	total := len(header) + int(first.Size()) + len(r.moduleTail) + len(r.suffix)
	if total > artifacts.MaxSize {
		return Package{}, site.ErrLimit
	}
	if int64(out.Len()) != first.Size() {
		return Package{}, site.ErrIntegrity
	}
	out.Grow(total - out.Len())
	raw := out.Bytes()[:total]
	end := len(header) + out.Len()
	copy(raw[len(header):end], out.Bytes())
	copy(raw, header)
	copy(raw[end:], r.moduleTail)
	copy(raw[end+len(r.moduleTail):], r.suffix)
	// Stream the independent rebuild directly into a digest.
	check := sha256.New()
	check.Write(header)
	second, err := site.Pack(ctx, dir, check)
	if err != nil {
		return Package{}, err
	}
	check.Write(r.moduleTail)
	check.Write(r.suffix)
	rec := receipt(index, raw[start:end], raw)
	if !bytes.Equal(index, second.Bytes()) || hex.EncodeToString(check.Sum(nil)) != rec.Component {
		return Package{}, site.ErrIntegrity
	}
	return Inspect(ctx, rec, raw)
}

// Inspect accepts only the built-in program and canonical data framing.
// No component parser or executable is needed to check an untrusted build.
func Inspect(ctx context.Context, rec wasmapp.Receipt, raw []byte) (Package, error) {
	if err := ctx.Err(); err != nil {
		return Package{}, err
	}
	if !Pins(rec) || len(raw) < 10 || len(raw) > artifacts.MaxSize {
		return Package{}, site.ErrIntegrity
	}
	r, err := template()
	if err != nil {
		return Package{}, err
	}
	_, n := binary.Uvarint(raw[9:])
	if n <= 0 {
		return Package{}, site.ErrIntegrity
	}
	pos := 9 + n + len(r.core) + 1
	if pos >= len(raw) {
		return Package{}, site.ErrIntegrity
	}
	_, n = binary.Uvarint(raw[pos:])
	if n <= 0 {
		return Package{}, site.ErrIntegrity
	}
	pos += n + 2
	if pos >= len(raw) {
		return Package{}, site.ErrIntegrity
	}
	span, k := binary.Uvarint(raw[pos:])
	if k <= 0 || span < 4 || span > artifacts.MaxSize {
		return Package{}, site.ErrIntegrity
	}
	pre, start := r.prefix(int(span))
	end := len(pre) + int(span)
	if end+len(r.moduleTail)+len(r.suffix) != len(raw) || !bytes.HasPrefix(raw, pre) ||
		!bytes.HasPrefix(raw[end:], r.moduleTail) || !bytes.HasSuffix(raw, r.suffix) {
		return Package{}, site.ErrIntegrity
	}
	payload := raw[len(pre):end]
	length := binary.LittleEndian.Uint32(payload)
	if length > site.MaxManifest || int(length) > len(payload)-4 {
		return Package{}, site.ErrIntegrity
	}
	index, data := payload[4:4+length], payload[4+length:]
	if rec != receipt(index, raw[start:end], raw) {
		return Package{}, site.ErrIntegrity
	}
	m, err := site.Parse(index)
	if err != nil || m.Size() != int64(len(data)) {
		return Package{}, site.ErrIntegrity
	}
	p := Package{Manifest: m, Files: data, Component: raw, Receipt: rec}
	if err = site.Verify(ctx, m, p.Fetch); err != nil {
		return Package{}, err
	}
	return p, nil
}

// Request addresses bytes within the file area only. The handler checks
// the answer against the expected chunk in the signed index.
func Request(offset int64, length int) ([]byte, error) {
	if offset < 0 || length <= 0 || length > site.ChunkSize || offset > site.MaxSize-int64(length) {
		return nil, errors.New("invalid website range")
	}
	buf := binary.LittleEndian.AppendUint32([]byte{'R'}, uint32(offset))
	return binary.LittleEndian.AppendUint32(buf, uint32(length)), nil
}
