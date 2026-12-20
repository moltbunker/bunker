package site

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// Both the packer and the server resolve paths against the manifest alone.
// A redirect gives a directory page the right base for relative URLs.
func lookup(index map[string]int, pathname string) (int, bool, bool) {
	if pathname == "/" {
		i, ok := index["index.html"]
		return i, false, ok
	}
	name, ok := strings.CutPrefix(pathname, "/")
	if !ok || len(name) > maxPath+1 {
		return 0, false, false
	}
	directory := strings.HasSuffix(name, "/")
	name = strings.TrimSuffix(name, "/")
	if name == "." || !fs.ValidPath(name) {
		return 0, false, false
	}
	if i, ok := index[name]; ok && !directory {
		return i, false, true
	}
	if i, ok := index[name+"/index.html"]; ok {
		return i, !directory, true
	}
	if !directory {
		i, ok := index[name+".html"]
		return i, false, ok
	}
	return 0, false, false
}

func encodedSeparator(u *url.URL) bool {
	return strings.Contains(strings.ToLower(u.RawPath), "%2f") || strings.Contains(u.Path, "\\")
}

// Check static HTML references without executing scripts or opening URLs.
func checkLinks(ctx context.Context, page string, src io.Reader, index map[string]int) error {
	base := &url.URL{Path: "/" + page}
	z := html.NewTokenizer(src)
	z.SetMaxBuf(4 << 20)
	seen := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		kind := z.Next()
		if kind == html.ErrorToken {
			if z.Err() == io.EOF && seen {
				return nil
			}
			return ErrLinks
		}
		raw := z.Raw()
		if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
			return ErrLinks
		}
		seen = seen || len(bytes.TrimSpace(raw)) != 0
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
			continue
		}
		name, more := z.TagName()
		tag := string(name)
		for more {
			key, value, next := z.TagAttr()
			more = next
			switch string(key) {
			case "href", "xlink:href", "src", "poster":
				if !checkRef(base, tag, strings.TrimSpace(string(value)), index) {
					return ErrLinks
				}
			case "srcset", "imagesrcset":
				if !checkSrcset(base, tag, string(value), index) {
					return ErrLinks
				}
			}
		}
	}
}

func checkRef(base *url.URL, tag, value string, index map[string]int) bool {
	if value == "" || strings.HasPrefix(value, "#") {
		return true
	}
	if strings.HasPrefix(value, "data:") {
		return tag != "base"
	}
	ref, err := url.Parse(value)
	if err != nil {
		return false
	}
	if ref.IsAbs() || ref.Host != "" {
		return tag != "base" && (ref.Scheme == "" || ref.Scheme == "http" || ref.Scheme == "https" ||
			(tag == "a" && (ref.Scheme == "mailto" || ref.Scheme == "tel")))
	}
	if encodedSeparator(ref) {
		return false
	}
	target := base.ResolveReference(ref)
	if tag == "base" {
		if len(target.Path) > maxPath+1 {
			return false
		}
		// Query strings and fragments never participate in a file lookup.
		*base = url.URL{Path: target.Path}
		return true
	}
	_, _, ok := lookup(index, target.Path)
	return ok
}

// A candidate URL can contain commas, including a data URL's separator.
// Only a trailing comma or the descriptor's delimiter ends a candidate.
func checkSrcset(base *url.URL, tag, value string, index map[string]int) bool {
	const spaces = " \t\r\n\f"
	for {
		value = strings.TrimLeft(value, spaces+",")
		if value == "" {
			return true
		}
		i := strings.IndexAny(value, spaces)
		if i < 0 {
			i = len(value)
		}
		candidate := strings.TrimRight(value[:i], ",")
		if !checkRef(base, tag, candidate, index) {
			return false
		}
		if len(candidate) == i {
			_, value, _ = strings.Cut(value[i:], ",")
		} else {
			value = value[i:]
		}
	}
}
