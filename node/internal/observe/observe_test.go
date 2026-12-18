package observe

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// read takes every stored line of dir apart.
func read(t *testing.T, dir string) []Step {
	t.Helper()
	var out []Step
	for _, line := range Stored(dir) {
		s, ok := Read(line)
		if !ok {
			t.Fatalf("Stored returned a line that Read refuses: %s", line)
		}
		out = append(out, s)
	}
	return out
}

// A root step and its child come back from the file with the IDs that tie
// them together.
func TestStepsComeBack(t *testing.T) {
	if TraceOf("q1") != TraceOf("q1") || TraceOf("q1") == TraceOf("q2") || TraceOf("q1") == (TraceID{}) {
		t.Fatal("the trace of a request is not stable, or not its own")
	}
	dir := filepath.Join(t.TempDir(), "logs")
	r := Open(Options{Service: "node", Dir: dir, All: true})
	ctx := Into(context.Background(), r)
	if !All(ctx) || All(context.Background()) {
		t.Fatal("All does not follow the recorder")
	}
	trace, id := TraceOf("q1"), SpanID{9, 9, 9, 9, 9, 9, 9, 9}
	ctx, root := Root(ctx, "control.QueryAgent", "q1", trace, id)
	if Request(ctx) != "q1" {
		t.Fatal("the request ID is not carried")
	}
	exchange := strings.Repeat("ab", 16)
	_, child := Begin(ctx, "clone.query")
	child.Number("slot", 2).Word("exchange", exchange).Link(TraceID{1, 2, 3}, SpanID{4, 5, 6})
	child.End("refused")
	root.Word("role", "cli").End("DeadlineExceeded")
	r.Close()

	steps := read(t, dir)
	if len(steps) != 2 {
		t.Fatalf("%d steps stored, want 2", len(steps))
	}
	c, p := steps[0], steps[1]
	want := hex.EncodeToString(trace[:])
	if p.Name != "control.QueryAgent" || p.Service != "bunker-node" || p.Trace != want || p.Span != hex.EncodeToString(id[:]) ||
		p.Parent != "" || p.Request != "q1" || p.Outcome != "DeadlineExceeded" || p.Words["role"] != "cli" || p.LinkTrace != "" {
		t.Fatalf("root step: %+v", p)
	}
	if c.Name != "clone.query" || c.Trace != want || c.Parent != p.Span || c.Span == p.Span || c.Request != "q1" || c.Outcome != "refused" ||
		c.Numbers["slot"] != 2 || c.Words["exchange"] != exchange ||
		c.LinkTrace != hex.EncodeToString([]byte{1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) || c.LinkSpan != "0405060000000000" {
		t.Fatalf("child step: %+v", c)
	}
	if c.Start.After(c.End) || p.Start.After(c.Start) || c.End.After(p.End) {
		t.Fatal("times out of order", p.Start, c.Start, c.End, p.End)
	}

	// A zero ID gets a new one, and a step without a request starts a
	// trace of its own.
	_, a := Root(Into(context.Background(), r), "x", "q1", trace, SpanID{})
	_, b := Begin(Into(context.Background(), r), "y")
	if a.id == (SpanID{}) || b.trace == trace || b.trace == (TraceID{}) {
		t.Fatal("IDs were not made")
	}
}

// A record keeps words, numbers and IDs only. Anything else is stored as
// the word invalid and never reaches the file.
func TestOnlyWordsAreKept(t *testing.T) {
	bad := []string{
		"has space", "a/b", "line\nbreak", `quo"te`, strings.Repeat("a", 129), strings.Repeat("b", 200),
		"the planted SYNTHETIC-SECRET-7f3a9c41 sentence", "/private/tmp/profile", "-leading", "é",
	}
	dir := filepath.Join(t.TempDir(), "logs")
	r := Open(Options{Service: "node has space", Dir: dir, All: true})
	ctx := Into(context.Background(), r)
	for _, v := range bad {
		ctx, root := Root(ctx, v, v, TraceOf(v), SpanID{})
		_, s := Begin(ctx, "step")
		s.Word("w", v).Word(v, "ok-word").Number(v, 1)
		s.End(v)
		root.End("ok")
	}
	_, s := Begin(ctx, "edge")
	s.Word("long", strings.Repeat("c", 128)).End("")
	r.Close()

	raw, err := os.ReadFile(filepath.Join(dir, "steps.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range bad {
		for _, form := range []string{v, strings.TrimSuffix(strings.TrimPrefix(strconv.Quote(v), `"`), `"`)} {
			if bytes.Contains(raw, []byte(form)) {
				t.Fatalf("%q reached the file", v)
			}
		}
	}
	steps := read(t, dir)
	if len(steps) != 2*len(bad)+1 {
		t.Fatalf("%d steps stored, want %d", len(steps), 2*len(bad)+1)
	}
	for _, st := range steps[:2*len(bad)] {
		if st.Service != "bunker-invalid" {
			t.Fatal("service:", st.Service)
		}
		if st.Name == "step" {
			if st.Outcome != "invalid" || st.Request != "invalid" || st.Words["w"] != "invalid" || st.Words["invalid"] != "ok-word" || st.Numbers["invalid"] != 1 {
				t.Fatalf("child step: %+v", st)
			}
		} else if st.Name != "invalid" || st.Request != "invalid" || st.Outcome != "ok" {
			t.Fatalf("root step: %+v", st)
		}
	}
	if last := steps[len(steps)-1]; last.Words["long"] != strings.Repeat("c", 128) || last.Outcome != "invalid" {
		t.Fatalf("a 128-character word or an empty outcome: %+v", last)
	}
}

// line is one stored line, as a recorder writes it.
func line(t *testing.T) []byte {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "logs")
	r := Open(Options{Service: "clone", Dir: dir})
	ctx, root := Root(Into(context.Background(), r), "clone.answer", strings.Repeat("ab", 16), TraceID{1}, SpanID{2})
	_, s := Begin(ctx, "worker.run")
	s.Word("worker_request", "ABC").Number("wall_ms", 1000).Link(TraceID{3}, SpanID{4})
	s.End("watchdog")
	root.End("watchdog")
	r.Close()
	lines := Stored(dir)
	if len(lines) != 2 {
		t.Fatal("no line to start from")
	}
	return bytes.TrimSuffix(lines[0], []byte("\n"))
}

// Read and Stored refuse anything that a recorder could not have written,
// and Stored opens nothing but the two regular files.
func TestOtherLinesAreRefused(t *testing.T) {
	good := line(t)
	if _, ok := Read(good); !ok {
		t.Fatal("refused a line that a recorder wrote")
	}
	change := func(edit func(m map[string]any, sp map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(good, &m); err != nil {
			t.Fatal(err)
		}
		rs := m["resourceSpans"].([]any)[0].(map[string]any)
		sp := rs["scopeSpans"].([]any)[0].(map[string]any)["spans"].([]any)[0].(map[string]any)
		edit(m, sp)
		out, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	attr := func(sp map[string]any, key string, value any) {
		sp["attributes"] = append(sp["attributes"].([]any), map[string]any{"key": key, "value": value})
	}
	secret := "SYNTHETIC-SECRET-7f3a9c41 planted here"
	hostile := map[string][]byte{
		"an extra field at the top":  change(func(m, _ map[string]any) { m["note"] = secret }),
		"an extra field in the span": change(func(_, sp map[string]any) { sp["note"] = secret }),
		"an extra field in a value": change(func(_, sp map[string]any) {
			attr(sp, "bunker.x", map[string]any{"stringValue": "a", "bytesValue": "c2VjcmV0"})
		}),
		"two spans": change(func(m, sp map[string]any) {
			rs := m["resourceSpans"].([]any)[0].(map[string]any)
			ss := rs["scopeSpans"].([]any)[0].(map[string]any)
			ss["spans"] = []any{sp, sp}
		}),
		"two resources": change(func(m, _ map[string]any) {
			m["resourceSpans"] = []any{m["resourceSpans"].([]any)[0], m["resourceSpans"].([]any)[0]}
		}),
		"a trace that is not hex":  change(func(_, sp map[string]any) { sp["traceId"] = strings.Repeat("zz", 16) }),
		"a short trace":            change(func(_, sp map[string]any) { sp["traceId"] = "0102" }),
		"a span that is not hex":   change(func(_, sp map[string]any) { sp["spanId"] = "SYNTHETIC" }),
		"a parent that is not hex": change(func(_, sp map[string]any) { sp["parentSpanId"] = "../../etc" }),
		"a value with spaces":      change(func(_, sp map[string]any) { attr(sp, "bunker.note", map[string]any{"stringValue": secret}) }),
		"a path as a value":        change(func(_, sp map[string]any) { attr(sp, "bunker.note", map[string]any{"stringValue": "/private/tmp/x"}) }),
		"a name with spaces":       change(func(_, sp map[string]any) { sp["name"] = secret }),
		"a key without the prefix": change(func(_, sp map[string]any) { attr(sp, "note", map[string]any{"stringValue": "a"}) }),
		"a key with spaces":        change(func(_, sp map[string]any) { attr(sp, "bunker.a b", map[string]any{"stringValue": "a"}) }),
		"a value of two kinds":     change(func(_, sp map[string]any) { attr(sp, "bunker.x", map[string]any{"stringValue": "a", "intValue": "1"}) }),
		"a value of no kind":       change(func(_, sp map[string]any) { attr(sp, "bunker.x", map[string]any{}) }),
		"a number that is not one": change(func(_, sp map[string]any) { attr(sp, "bunker.x", map[string]any{"intValue": "1e3"}) }),
		"another kind of span":     change(func(_, sp map[string]any) { sp["kind"] = 2 }),
		"another status":           change(func(_, sp map[string]any) { sp["status"] = map[string]any{"code": 0} }),
		"a status with a message":  change(func(_, sp map[string]any) { sp["status"] = map[string]any{"code": 2, "message": secret} }),
		"no start":                 change(func(_, sp map[string]any) { sp["startTimeUnixNano"] = "0" }),
		"two links":                change(func(_, sp map[string]any) { sp["links"] = append(sp["links"].([]any), sp["links"].([]any)[0]) }),
		"a link that is not hex":   change(func(_, sp map[string]any) { sp["links"] = []any{map[string]any{"traceId": "x", "spanId": "y"}} }),
		"no outcome":               change(func(_, sp map[string]any) { sp["attributes"] = sp["attributes"].([]any)[1:] }),
		"another service attribute": change(func(m, _ map[string]any) {
			m["resourceSpans"].([]any)[0].(map[string]any)["resource"] = map[string]any{"attributes": []any{map[string]any{"key": "host.name", "value": map[string]any{"stringValue": "mac"}}}}
		}),
		"too many attributes": change(func(_, sp map[string]any) {
			for i := range 9 {
				attr(sp, fmt.Sprintf("bunker.n%d", i), map[string]any{"intValue": "1"})
			}
		}),
		"two lines in one":       append(append(bytes.Clone(good), '\n'), good...),
		"two values on one line": append(bytes.Clone(good), good...),
		"an oversized line":      append(bytes.Clone(good[:len(good)-1]), append(bytes.Repeat([]byte(" "), 4096), '}')...),
		"JSON of another shape":  []byte(`{"spans":[{"name":"x"}]}`),
		"an empty export":        []byte(`{"resourceSpans":[]}`),
		"null":                   []byte(`null`),
		"an array":               []byte(`[1,2]`),
		"a string":               []byte(`"SYNTHETIC-SECRET-7f3a9c41"`),
		"an empty line":          nil,
	}
	for name, l := range hostile {
		if _, ok := Read(l); ok {
			t.Errorf("Read took %s: %s", name, l)
		}
	}

	// In the file, the good lines stay and every other one is left out.
	dir := t.TempDir()
	var file bytes.Buffer
	file.Write(append(bytes.Clone(good), '\n'))
	for _, l := range hostile {
		if !bytes.Contains(l, []byte("\n")) {
			file.Write(append(bytes.Clone(l), '\n'))
		}
	}
	file.Write(append(bytes.Clone(good), '\n'))
	if err := os.WriteFile(filepath.Join(dir, "steps.jsonl"), file.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Stored(dir); len(got) != 2 || !bytes.Equal(bytes.TrimSuffix(got[0], []byte("\n")), good) {
		t.Fatalf("Stored returned %d lines, want the 2 good ones", len(got))
	}

	// A line far longer than any record must not hide the good lines after it.
	long := append(bytes.Repeat([]byte("x"), 20000), '\n')
	tail := append(append(append(bytes.Clone(good), '\n'), long...), append(bytes.Clone(good), '\n')...)
	if err := os.WriteFile(filepath.Join(dir, "steps.jsonl"), tail, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := Stored(dir); len(got) != 2 {
		t.Errorf("after a %d-byte line, Stored returned %d good lines, want 2", len(long), len(got))
	}

	// A FIFO is not read and does not hang. A link is not followed.
	if err := os.Remove(filepath.Join(dir, "steps.jsonl")); err != nil || syscall.Mkfifo(filepath.Join(dir, "steps.jsonl"), 0o600) != nil {
		t.Fatal("FIFO", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "steps.old.jsonl"), append(bytes.Clone(good), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan [][]byte, 1)
	go func() { done <- Stored(dir) }()
	select {
	case got := <-done:
		if len(got) != 1 {
			t.Fatalf("with a FIFO for the newer file, %d lines, want the older file's 1", len(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stored waits on a FIFO")
	}
	outside := filepath.Join(t.TempDir(), "elsewhere.jsonl")
	if err := os.WriteFile(outside, append(bytes.Clone(good), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"steps.jsonl", "steps.old.jsonl"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil || os.Symlink(outside, filepath.Join(dir, name)) != nil {
			t.Fatal("link", err)
		}
	}
	if got := Stored(dir); len(got) != 0 {
		t.Fatal("Stored followed a link")
	}

	// A recorder does not write through a link either.
	r := Open(Options{Service: "node", Dir: dir})
	_, s := Begin(Into(context.Background(), r), "x")
	s.End("failed")
	r.Close()
	if after, _ := os.ReadFile(outside); !bytes.Equal(after, append(bytes.Clone(good), '\n')) || r.Dropped() != 1 {
		t.Fatalf("a recorder wrote through a link, or did not count the record it dropped (%d)", r.Dropped())
	}
}

// A folder never holds more than the two files, each at most MaxFileBytes,
// and the newest step is always there.
func TestRecordsStayBounded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	r := Open(Options{Service: "node", Dir: dir, All: true})
	ctx := Into(context.Background(), r)
	word := strings.Repeat("w", 128)
	const steps = 4000
	var size int
	for i := range steps {
		// Wait for room in the queue, so that every step is stored.
		for len(r.queue) > queued/2 {
			time.Sleep(time.Millisecond)
		}
		_, s := Root(ctx, "step", fmt.Sprintf("q%d", i), TraceOf(fmt.Sprint(i)), SpanID{})
		for k := range maxAttrs {
			s.Word(fmt.Sprintf("k%d", k), word)
		}
		if i == 0 {
			size = len(s.line(time.Now(), "ok"))
		}
		s.End("ok")
	}
	r.Close()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > MaxFileBytes {
			t.Fatalf("%s: %v, %d bytes", e.Name(), err, info.Size())
		}
		names = append(names, fmt.Sprintf("%s %d bytes", e.Name(), info.Size()))
	}
	if len(entries) != 2 || entries[0].Name() != "steps.jsonl" || entries[1].Name() != "steps.old.jsonl" {
		t.Fatal("files in the folder:", names)
	}
	steps2 := read(t, dir)
	if last := steps2[len(steps2)-1]; last.Request != fmt.Sprintf("q%d", steps-1) || r.Dropped() != 0 {
		t.Fatalf("newest step %q, %d dropped", last.Request, r.Dropped())
	}
	t.Logf("%d steps of %d bytes (%.1f MiB) left %s, %d steps readable", steps, size, float64(steps*size)/(1<<20), strings.Join(names, " and "), len(steps2))
}

// counts reads one series from the counts.
func counts(t *testing.T, r *Recorder, series string) float64 {
	t.Helper()
	var b bytes.Buffer
	if err := r.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	for l := range strings.Lines(b.String()) {
		if rest, ok := strings.CutPrefix(strings.TrimSuffix(l, "\n"), series+" "); ok {
			n, err := strconv.ParseFloat(rest, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatalf("no %s in the counts", series)
	return 0
}

// Records that cannot be kept never hold up the steps they are about.
func TestRecordsNeverHoldUpWork(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(t *testing.T) string
	}{
		{"a folder that cannot be made", func(t *testing.T) string {
			parent := filepath.Join(t.TempDir(), "file")
			if err := os.WriteFile(parent, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(parent, "logs")
		}},
		{"a FIFO that nobody reads", func(t *testing.T) string {
			dir := filepath.Join(t.TempDir(), "logs")
			fifo := filepath.Join(dir, "steps.jsonl")
			if err := os.Mkdir(dir, 0o700); err != nil || syscall.Mkfifo(fifo, 0o600) != nil {
				t.Fatal("FIFO", err)
			}
			// Let a writer that waits for a reader go at the end.
			t.Cleanup(func() {
				if f, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
					time.Sleep(100 * time.Millisecond)
					_ = f.Close()
				}
			})
			return dir
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logged atomic.Int64
			log := slog.New(slog.NewJSONHandler(writerFunc(func(p []byte) (int, error) { logged.Add(1); return len(p), nil }), nil))
			r := Open(Options{Service: "node", Dir: c.setup(t), Log: log, All: true})
			ctx := Into(context.Background(), r)
			const steps = 10000
			began := time.Now()
			for range steps {
				_, s := Begin(ctx, "step")
				s.Word("exchange", "ab").End("failed")
			}
			took := time.Since(began)
			if took > 5*time.Second {
				t.Fatalf("%d steps took %s", steps, took)
			}
			before := r.Dropped()
			if before == 0 {
				t.Fatal("nothing was counted as dropped")
			}
			if n := counts(t, r, `bunker_steps_total{step="step",outcome="failed"}`); n != steps {
				t.Fatalf("counted %v steps, want %d", n, steps)
			}
			began = time.Now()
			r.Close()
			closing := time.Since(began)
			if closing > 2500*time.Millisecond {
				t.Fatal("Close took", closing)
			}
			t.Logf("%d failed steps ended in %s (%s each); %d dropped by then, %d after Close, which took %s; %d log lines",
				steps, took.Round(time.Millisecond), (took / steps).Round(10*time.Nanosecond), before, r.Dropped(), closing.Round(time.Millisecond), logged.Load())
			if r.Dropped() != steps {
				t.Errorf("%d of %d steps that were not stored are counted as dropped", r.Dropped(), steps)
			}
		})
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Without All only failed and slow steps are kept. With All every one.
// Every step is counted either way.
func TestWhichStepsAreKept(t *testing.T) {
	for _, all := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "logs")
		r := Open(Options{Service: "node", Dir: dir, All: all})
		ctx := Into(context.Background(), r)
		_, s := Begin(ctx, "fast")
		s.End("ok")
		_, s = Begin(ctx, "failed")
		s.End("refused")
		_, s = Begin(ctx, "slow")
		s.start = s.start.Add(-Slow)
		s.End("ok")
		_, s = Begin(ctx, "fast")
		s.End("ok")
		s.End("refused")
		r.Close()
		var names []string
		for _, st := range read(t, dir) {
			names = append(names, st.Name)
		}
		want := "failed slow"
		if all {
			want = "fast failed slow fast"
		}
		if strings.Join(names, " ") != want {
			t.Fatalf("with All %v kept %q, want %q", all, names, want)
		}
		if counts(t, r, `bunker_steps_total{step="fast",outcome="ok"}`) != 2 || counts(t, r, `bunker_steps_total{step="failed",outcome="refused"}`) != 1 {
			t.Fatal("counts")
		}
	}
	var none *Recorder
	_, s := Begin(Into(context.Background(), none), "x")
	s.Number("n", 1).Word("w", "v").Link(TraceID{}, SpanID{}).End("ok")
	if none.Dropped() != 0 || none.WriteMetrics(io.Discard) != nil {
		t.Fatal("a nil recorder")
	}
}

var (
	metricName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	sample     = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(?:[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\[\\"n])*"(?:,[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\[\\"n])*")*)?\})? (\S+)$`)
)

// promText checks the Prometheus text format line by line: a HELP and a
// TYPE before the samples of each name, the samples of one name together,
// and one sample for each series. It returns the samples.
func promText(t *testing.T, text string) map[string]float64 {
	t.Helper()
	if !strings.HasSuffix(text, "\n") {
		t.Fatal("the text does not end with a new line")
	}
	samples := map[string]float64{}
	help, kind := map[string]bool{}, map[string]string{}
	done := map[string]bool{}
	current := ""
	for l := range strings.Lines(text) {
		l = strings.TrimSuffix(l, "\n")
		if rest, ok := strings.CutPrefix(l, "# HELP "); ok {
			name, doc, _ := strings.Cut(rest, " ")
			if !metricName.MatchString(name) || help[name] || done[name] || doc == "" || strings.Contains(doc, `\`) {
				t.Fatalf("HELP line: %q", l)
			}
			help[name] = true
			continue
		}
		if rest, ok := strings.CutPrefix(l, "# TYPE "); ok {
			name, k, _ := strings.Cut(rest, " ")
			if !metricName.MatchString(name) || kind[name] != "" || done[name] || (k != "counter" && k != "gauge") {
				t.Fatalf("TYPE line: %q", l)
			}
			kind[name] = k
			if current != "" && current != name {
				done[current] = true
			}
			current = name
			continue
		}
		m := sample.FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("not a sample: %q", l)
		}
		if m[1] != current || !help[m[1]] {
			t.Fatalf("sample of %s outside its block, after HELP and TYPE of %s", m[1], current)
		}
		v, err := strconv.ParseFloat(m[3], 64)
		if err != nil || (kind[m[1]] == "counter" && v < 0) {
			t.Fatalf("value of %q", l)
		}
		series := m[1] + m[2]
		if _, twice := samples[series]; twice {
			t.Fatal("a series twice:", series)
		}
		samples[series] = v
	}
	return samples
}

// The counts are in the Prometheus text format, and they are right.
func TestMetricsText(t *testing.T) {
	r := Open(Options{Service: "node"})
	defer r.Close()
	ctx := Into(context.Background(), r)
	for _, outcome := range []string{"ok", "ok", "ok", "DeadlineExceeded", "watchdog"} {
		_, s := Begin(ctx, "control.QueryAgent")
		s.End(outcome)
	}
	_, s := Begin(ctx, "has space")
	s.End(`a"b\c`)
	r.Gauge("bunker_jobs_active", "Worker runs in progress.", func() float64 { return 2 })
	r.Gauge("bunker_memory_reserved_bytes", "Memory held.", func() float64 { return 3 << 30 })
	r.Gauge("bunker_peers_connected", "A help\nwith a new line.", func() float64 { return 9 })
	r.Gauge("other_name", "Not ours.", func() float64 { return 9 })
	r.Gauge("bunker_Upper", "Not a name.", func() float64 { return 9 })
	var b bytes.Buffer
	if err := r.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	got := promText(t, b.String())
	want := map[string]float64{
		`bunker_steps_total{step="control.QueryAgent",outcome="ok"}`:               3,
		`bunker_steps_total{step="control.QueryAgent",outcome="DeadlineExceeded"}`: 1,
		`bunker_steps_total{step="control.QueryAgent",outcome="watchdog"}`:         1,
		`bunker_steps_total{step="invalid",outcome="invalid"}`:                     1,
		`bunker_records_dropped_total`:                                             0,
		`bunker_jobs_active`:                                                       2,
		`bunker_memory_reserved_bytes`:                                             3 << 30,
	}
	for series, n := range want {
		if v, ok := got[series]; !ok || v != n {
			t.Errorf("%s = %v, want %v", series, v, n)
		}
	}
	seconds := 0
	for series := range got {
		if strings.HasPrefix(series, "bunker_step_seconds_total{") {
			seconds++
		}
	}
	if len(got) != len(want)+seconds || seconds != 4 {
		t.Fatalf("%d series, %d of them times:\n%s", len(got), seconds, b.String())
	}

	// A mistake that makes up new names cannot grow the counts without end.
	for i := range 2 * maxSeries {
		_, s := Begin(ctx, fmt.Sprintf("made.%d", i))
		s.End("ok")
	}
	b.Reset()
	_ = r.WriteMetrics(&b)
	got = promText(t, b.String())
	if n := strings.Count(b.String(), "\nbunker_steps_total{"); n > maxSeries+1 || got[`bunker_steps_total{step="other",outcome="other"}`] == 0 {
		t.Fatalf("%d series after %d names", n, 2*maxSeries)
	}
}

// The counts are served at a loopback address only, to GET /metrics with
// that address as its Host.
func TestServeOnlyLoopback(t *testing.T) {
	r := Open(Options{Service: "node"})
	defer r.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	for _, bad := range []string{fmt.Sprintf("0.0.0.0:%d", port), fmt.Sprintf("localhost:%d", port), fmt.Sprintf("[::]:%d", port),
		fmt.Sprintf("192.168.1.2:%d", port), "127.0.0.1:0", "127.0.0.1", ":9000", ""} {
		if err := r.Serve(ctx, bad); !errors.Is(err, ErrMetrics) {
			t.Errorf("Serve(%q): %v", bad, err)
		}
	}
	var none *Recorder
	if !errors.Is(none.Serve(ctx, addr), ErrMetrics) {
		t.Error("a nil recorder served")
	}
	if err := r.Serve(ctx, addr); err != nil {
		t.Fatal(err)
	}
	ask := func(method, path, host string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+addr+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	code, body := ask("GET", "/metrics", addr)
	if code != 200 || !strings.Contains(body, "bunker_records_dropped_total 0\n") {
		t.Fatal("GET /metrics:", code, body)
	}
	promText(t, body)
	for _, c := range []struct{ method, path, host string }{
		{"GET", "/metrics", fmt.Sprintf("localhost:%d", port)},
		{"GET", "/metrics", "127.0.0.1"},
		{"GET", "/metrics", "attacker.example"},
		{"POST", "/metrics", addr},
		{"PUT", "/metrics", addr},
		{"GET", "/", addr},
		{"GET", "/metrics/x", addr},
		{"GET", "/debug/pprof/", addr},
	} {
		if code, body := ask(c.method, c.path, c.host); code == 200 || strings.Contains(body, "bunker_") {
			t.Errorf("%s %s with Host %s: %d", c.method, c.path, c.host, code)
		}
	}
	cancel()
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			break
		}
		_ = c.Close()
		if time.Now().After(end) {
			t.Fatal("still served after ctx ended")
		}
	}
}
