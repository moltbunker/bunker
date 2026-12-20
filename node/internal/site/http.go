package site

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// Handler serves a single pinned package. The caller must enforce the exact
// listener host and origin isolation. It never uses a request as a disk path.
func Handler(m Manifest, fetch Fetch) (http.Handler, error) {
	if !m.valid() || fetch == nil {
		return nil, ErrManifest
	}
	// Own the manifest including its slices throughout the server lifetime.
	sealed, err := Parse(m.Bytes())
	if err != nil {
		return nil, err
	}
	index := make(map[string]int, len(sealed.Files))
	offsets := make([]int64, len(sealed.Files))
	var offset int64
	for i, f := range sealed.Files {
		index[f.Path] = i
		offsets[i] = offset
		offset += f.Size
	}
	active := make(chan struct{}, 4)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; object-src 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if !allowRequest(w, r) {
			return
		}
		i, redirect, ok := lookup(index, r.URL.Path)
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if redirect {
			location := r.URL.EscapedPath() + "/"
			if r.URL.RawQuery != "" {
				location += "?" + r.URL.RawQuery
			}
			h.Set("Location", location)
			w.WriteHeader(http.StatusPermanentRedirect)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		case <-ctx.Done():
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		serve(ctx, w, r, fetch, offsets[i], sealed.Files[i])
	}), nil
}

// Reject cross-origin reads before querying a clone.
func allowRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return false
	}
	if r.ContentLength != 0 || r.URL.IsAbs() || r.URL.Host != "" || encodedSeparator(r.URL) {
		w.WriteHeader(http.StatusBadRequest)
		return false
	}
	from := r.Header.Get("Sec-Fetch-Site")
	origin := r.Header.Values("Origin")
	if len(r.Header.Values("Sec-Fetch-Site")) > 1 || from != "" && from != "none" && from != "same-origin" ||
		len(origin) > 0 && (len(origin) != 1 || origin[0] != "http://"+r.Host) {
		w.WriteHeader(http.StatusForbidden)
		return false
	}
	return true
}

func serve(ctx context.Context, w http.ResponseWriter, r *http.Request, fetch Fetch, offset int64, f File) {
	h := w.Header()
	tag := "\"" + f.SHA256 + "\""
	for _, field := range r.Header.Values("If-None-Match") {
		for match := range strings.SplitSeq(field, ",") {
			match = strings.TrimSpace(match)
			if match == "*" || strings.TrimPrefix(match, "W/") == tag {
				h.Set("ETag", tag)
				h.Set("Cache-Control", "private, no-cache, no-transform")
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}
	start, end := int64(0), f.Size
	status := http.StatusOK
	h.Set("Accept-Ranges", "bytes")
	if ranges := r.Header.Values("Range"); len(ranges) > 0 && r.Method == http.MethodGet && (r.Header.Get("If-Range") == "" || r.Header.Get("If-Range") == tag) {
		var ok bool
		start, end, ok = byteRange(ranges[0], f.Size)
		if len(ranges) != 1 || !ok {
			h.Set("Content-Range", fmt.Sprintf("bytes */%d", f.Size))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		status = http.StatusPartialContent
	}
	// A changed final chunk must not yield a successful status or a valid
	// prefix. Larger responses use bounded scratch space instead of RAM.
	var body io.Reader
	if r.Method == http.MethodGet {
		var buf bytes.Buffer
		var sink io.Writer = &buf
		body = &buf
		if end-start > 1<<20 {
			tmp, err := os.CreateTemp("", "bunker-site-")
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			defer tmp.Close()
			if os.Remove(tmp.Name()) != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			sink = tmp
			body = io.NewSectionReader(tmp, 0, end-start)
		}
		if readInto(ctx, fetch, offset, f, start, end, sink) != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
	}
	h.Set("Content-Type", contentType(f.Path))
	h.Set("Content-Length", strconv.FormatInt(end-start, 10))
	h.Set("ETag", tag)
	h.Set("Cache-Control", "private, no-cache, no-transform")
	if status == http.StatusPartialContent {
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end-1, f.Size))
	}
	w.WriteHeader(status)
	if body != nil {
		_, _ = io.Copy(w, body)
	}
}

// Accept one contiguous byte range, including open and suffix forms.
// Multipart ranges can amplify a small request into repeated provider reads.
func byteRange(spec string, size int64) (start, end int64, ok bool) {
	rest, bytesUnit := strings.CutPrefix(spec, "bytes=")
	lo, hi, found := strings.Cut(rest, "-")
	if !bytesUnit || !found || size == 0 {
		return 0, 0, false
	}
	parse := func(s string) (int64, bool) {
		n, err := strconv.ParseUint(s, 10, 63)
		return int64(n), err == nil
	}
	if lo == "" {
		suffix, valid := parse(hi)
		return max(0, size-suffix), size, valid && suffix > 0
	}
	first, valid := parse(lo)
	if !valid || first >= size {
		return 0, 0, false
	}
	if hi == "" {
		return first, size, true
	}
	last, valid := parse(hi)
	return first, min(last, size-1) + 1, valid && last >= first
}
