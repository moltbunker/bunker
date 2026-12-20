// Package site indexes a public static website. The release authenticates the
// canonical manifest. A reader must pin it before fetching any file data.
package site

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"strings"
	"unicode"
)

const (
	ChunkSize   = 128 << 10
	MaxSize     = 63 << 20
	MaxManifest = 192 << 10

	version  = 1
	maxFiles = 1024
	maxDepth = 32
	maxPath  = 512
)

var (
	ErrManifest  = errors.New("invalid website manifest")
	ErrIntegrity = errors.New("website data differs from the sealed package")
	ErrFolder    = errors.New("choose a built website with public assets and an index.html at the top level")
	ErrAsset     = errors.New("website contains a hidden, linked or unsupported file")
	ErrLimit     = errors.New("website exceeds the file, path, manifest or total size limit")
	ErrLinks     = errors.New("invalid HTML or unresolved local website link")
)

// Files are sorted by path. Their bytes are packed in that order, with
// no padding. Chunk boundaries restart at the beginning of each file.
type Manifest struct {
	Version int    `json:"version"`
	Files   []File `json:"files"`
}

type File struct {
	Path   string   `json:"path"`
	Size   int64    `json:"size"`
	SHA256 string   `json:"sha256"`
	Chunks []string `json:"chunks"`
}

func (m Manifest) Size() int64 {
	var total int64
	for _, f := range m.Files {
		total += f.Size
	}
	return total
}

func (m Manifest) Pages() int {
	n := 0
	for _, f := range m.Files {
		if htmlPage(f.Path) {
			n++
		}
	}
	return n
}

// Bytes returns the exact signed representation of a validated manifest.
func (m Manifest) Bytes() []byte {
	raw, _ := json.Marshal(m)
	return raw
}

func Parse(raw []byte) (Manifest, error) {
	var m Manifest
	if len(raw) == 0 || len(raw) > MaxManifest || json.Unmarshal(raw, &m) != nil ||
		!bytes.Equal(raw, m.Bytes()) || !m.valid() {
		return Manifest{}, ErrManifest
	}
	return m, nil
}

func checksum(p []byte) string {
	digest := sha256.Sum256(p)
	return hex.EncodeToString(digest[:])
}

func digest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func (m Manifest) valid() bool {
	if m.Version != version || len(m.Files) == 0 || len(m.Files) > maxFiles {
		return false
	}
	paths := make(map[string]bool, len(m.Files))
	var previous string
	var total int64
	for _, f := range m.Files {
		if f.Path <= previous || !asset(f.Path) || f.Size < 0 || f.Size > MaxSize-total ||
			!digest(f.SHA256) || f.Chunks == nil || int64(len(f.Chunks)) != (f.Size+ChunkSize-1)/ChunkSize {
			return false
		}
		// A path cannot be both an asset and a directory.
		for parent := path.Dir(f.Path); parent != "."; parent = path.Dir(parent) {
			if paths[parent] {
				return false
			}
		}
		paths[f.Path] = true
		if f.Size == 0 && (f.SHA256 != checksum(nil) || htmlPage(f.Path)) {
			return false
		}
		if len(f.Chunks) == 1 && f.Chunks[0] != f.SHA256 {
			return false
		}
		for _, id := range f.Chunks {
			if !digest(id) {
				return false
			}
		}
		total += f.Size
		previous = f.Path
	}
	return paths["index.html"]
}

func publicPath(name string) bool {
	if len(name) > maxPath || !fs.ValidPath(name) || strings.Count(name, "/") >= maxDepth {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") || strings.TrimSpace(part) != part ||
			strings.ContainsAny(part, "\\%?#:") {
			return false
		}
		for _, c := range part {
			if !unicode.IsPrint(c) {
				return false
			}
		}
		lower := strings.ToLower(part)
		switch lower {
		case "node_modules", "package.json", "package-lock.json", "tsconfig.json", "composer.json", "deno.json", "firebase.json", "vercel.json",
			"wallet.json", "auth.json", "service_account.json", "serviceaccount.json", "api-key.json", "api_key.json", "apikey.json", "private-key.json":
			return false
		}
		stem, _, _ := strings.Cut(lower, ".")
		switch stem {
		case "secret", "secrets", "credentials", "password", "passwords", "private", "key", "keys", "keystore", "id_rsa", "id_ed25519", "service-account", "env":
			return false
		}
	}
	return true
}

func asset(name string) bool {
	return publicPath(name) && contentType(name) != ""
}

func htmlPage(name string) bool {
	return contentType(name) == "text/html; charset=utf-8"
}

// Keep response types independent of the host's MIME registry. Source maps,
// server scripts, archives and raw project files are outside this format.
func contentType(name string) string {
	return media[strings.ToLower(path.Ext(name))]
}

var media = map[string]string{
	".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
	".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
	".json": "application/json", ".webmanifest": "application/manifest+json", ".txt": "text/plain; charset=utf-8", ".xml": "application/xml", ".atom": "application/atom+xml", ".rss": "application/rss+xml",
	".wasm": "application/wasm", ".pdf": "application/pdf",
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".avif": "image/avif", ".webp": "image/webp",
	".svg": "image/svg+xml", ".gif": "image/gif", ".apng": "image/apng", ".ico": "image/x-icon",
	".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf", ".otf": "font/otf",
	".mp3": "audio/mpeg", ".ogg": "audio/ogg", ".wav": "audio/wav", ".m4a": "audio/mp4",
	".mp4": "video/mp4", ".webm": "video/webm", ".vtt": "text/vtt; charset=utf-8",
}
