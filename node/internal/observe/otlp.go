package observe

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// The record files hold one OpenTelemetry trace export in JSON on each
// line, with one span in it, so that the usual tools read them as they are.

type export struct {
	ResourceSpans []resourceSpans `json:"resourceSpans"`
}

type resourceSpans struct {
	Resource   resource     `json:"resource"`
	ScopeSpans []scopeSpans `json:"scopeSpans"`
}

type resource struct {
	Attributes []keyValue `json:"attributes"`
}

type scopeSpans struct {
	Scope scopeName `json:"scope"`
	Spans []span    `json:"spans"`
}

type scopeName struct {
	Name string `json:"name"`
}

type span struct {
	TraceID      string     `json:"traceId"`
	SpanID       string     `json:"spanId"`
	ParentSpanID string     `json:"parentSpanId,omitempty"`
	Name         string     `json:"name"`
	Kind         int        `json:"kind"`
	Start        string     `json:"startTimeUnixNano"`
	End          string     `json:"endTimeUnixNano"`
	Attributes   []keyValue `json:"attributes,omitempty"`
	Links        []link     `json:"links,omitempty"`
	Status       status     `json:"status"`
}

type link struct {
	TraceID string `json:"traceId"`
	SpanID  string `json:"spanId"`
}

type status struct {
	Code int `json:"code"`
}

type keyValue struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

// A whole number is a string in this format.
type anyValue struct {
	String *string `json:"stringValue,omitempty"`
	Int    *string `json:"intValue,omitempty"`
}

const (
	prefix     = "bunker."
	statusOK   = 1
	statusFail = 2
)

func text(key, value string) keyValue { return keyValue{key, anyValue{String: &value}} }

func (s *Span) line(end time.Time, outcome string) []byte {
	out := span{TraceID: hex.EncodeToString(s.trace[:]), SpanID: hex.EncodeToString(s.id[:]), Name: s.name, Kind: 1,
		Start: strconv.FormatInt(s.start.UnixNano(), 10), End: strconv.FormatInt(end.UnixNano(), 10), Status: status{statusFail}}
	if s.parent != (SpanID{}) {
		out.ParentSpanID = hex.EncodeToString(s.parent[:])
	}
	if outcome == "ok" {
		out.Status.Code = statusOK
	}
	out.Attributes = append(out.Attributes, text(prefix+"outcome", outcome))
	if s.request != "" {
		out.Attributes = append(out.Attributes, text(prefix+"request_id", s.request))
	}
	for _, a := range s.attrs {
		if a.text {
			out.Attributes = append(out.Attributes, text(prefix+a.key, a.word))
			continue
		}
		n := strconv.FormatInt(a.n, 10)
		out.Attributes = append(out.Attributes, keyValue{prefix + a.key, anyValue{Int: &n}})
	}
	if s.linked {
		out.Links = []link{{hex.EncodeToString(s.toTrace[:]), hex.EncodeToString(s.toSpan[:])}}
	}
	data, err := json.Marshal(export{[]resourceSpans{{
		Resource:   resource{[]keyValue{text("service.name", "bunker-"+s.r.service)}},
		ScopeSpans: []scopeSpans{{scopeName{"bunker"}, []span{out}}},
	}}})
	if err != nil {
		return nil
	}
	return append(data, '\n')
}

func hexID(s string, size int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == size
}

func stamp(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return time.Unix(0, n), err == nil && n > 0
}

// Read takes one stored line apart. It refuses a line that holds anything
// but what a recorder writes: another field, a second span, or a value
// that is not a word, a number or an ID.
func Read(line []byte) (Step, bool) {
	var e export
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if len(line) > 4096 || d.Decode(&e) != nil || d.More() || len(e.ResourceSpans) != 1 {
		return Step{}, false
	}
	rs := e.ResourceSpans[0]
	if len(rs.Resource.Attributes) != 1 || rs.Resource.Attributes[0].Key != "service.name" || rs.Resource.Attributes[0].Value.String == nil ||
		len(rs.ScopeSpans) != 1 || rs.ScopeSpans[0].Scope.Name != "bunker" || len(rs.ScopeSpans[0].Spans) != 1 {
		return Step{}, false
	}
	in := rs.ScopeSpans[0].Spans[0]
	out := Step{Service: *rs.Resource.Attributes[0].Value.String, Name: in.Name, Trace: in.TraceID, Span: in.SpanID, Parent: in.ParentSpanID,
		Words: map[string]string{}, Numbers: map[string]int64{}}
	var began, ended bool
	out.Start, began = stamp(in.Start)
	out.End, ended = stamp(in.End)
	if !word.MatchString(out.Service) || !word.MatchString(in.Name) || !hexID(in.TraceID, 16) || !hexID(in.SpanID, 8) ||
		(in.ParentSpanID != "" && !hexID(in.ParentSpanID, 8)) || !began || !ended || in.Kind != 1 ||
		(in.Status.Code != statusOK && in.Status.Code != statusFail) || len(in.Attributes) > maxAttrs+2 || len(in.Links) > 1 {
		return Step{}, false
	}
	for _, l := range in.Links {
		if !hexID(l.TraceID, 16) || !hexID(l.SpanID, 8) {
			return Step{}, false
		}
		out.LinkTrace, out.LinkSpan = l.TraceID, l.SpanID
	}
	for _, a := range in.Attributes {
		key := a.Key[min(len(a.Key), len(prefix)):]
		if a.Key != prefix+key || !word.MatchString(key) || (a.Value.String == nil) == (a.Value.Int == nil) {
			return Step{}, false
		}
		if a.Value.Int != nil {
			n, err := strconv.ParseInt(*a.Value.Int, 10, 64)
			if err != nil {
				return Step{}, false
			}
			out.Numbers[key] = n
			continue
		}
		if v := *a.Value.String; v != "" && !word.MatchString(v) {
			return Step{}, false
		}
		switch key {
		case "outcome":
			out.Outcome = *a.Value.String
		case "request_id":
			out.Request = *a.Value.String
		default:
			out.Words[key] = *a.Value.String
		}
	}
	return out, out.Outcome != ""
}

// Stored returns the lines kept in a recorder's folder, oldest first, that
// a recorder could have written. Any other line is left out. It reads at
// most the two files and never follows a link.
func Stored(dir string) [][]byte {
	var out [][]byte
	for _, name := range []string{older, current} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		if info, err := f.Stat(); err == nil && info.Mode().IsRegular() && info.Size() <= 2*MaxFileBytes {
			// A line too long to be a record is passed over, and the
			// lines after it are still read.
			lines := bufio.NewReaderSize(f, 8192)
			for {
				line, long, err := lines.ReadLine()
				if err != nil {
					break
				}
				whole := !long
				for long && err == nil {
					_, long, err = lines.ReadLine()
				}
				if _, ok := Read(line); whole && ok {
					out = append(out, bytes.Clone(line))
				}
			}
		}
		_ = f.Close()
	}
	return out
}
