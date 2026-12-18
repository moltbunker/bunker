// Package observe is what a node writes down about its own work: one record
// for each finished step, with the IDs that tie the steps of one request
// together, and counts of how the steps ended.
//
// A record holds fixed words, numbers and IDs, never what a caller sent.
// Writing a record down is never allowed to hold up the work it is about:
// one that cannot be queued or stored is dropped and counted.
package observe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"
)

// A word is all a record may hold besides numbers: an ID, a name or a code.
var word = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

func safe(s string) string {
	if s == "" || word.MatchString(s) {
		return s
	}
	return "invalid"
}

// TraceOf is the trace of a control request. Every program that sees the
// request ID gets the same trace, and nothing more has to be sent.
func TraceOf(request string) TraceID {
	sum := sha256.Sum256([]byte("bunker/trace/v1\x00" + request))
	return TraceID(sum[:16])
}

// Open starts a recorder. It cannot fail: without a folder that can be
// written, the counts still work and the records are dropped.
func Open(o Options) *Recorder {
	r := &Recorder{service: safe(o.Service), all: o.All, queue: make(chan step, queued),
		stop: make(chan struct{}), done: make(chan struct{}), series: make(map[[2]string]*tally)}
	r.dir.Store(&o.Dir)
	// The files and the log each have their own writer, so that a log
	// that nobody reads cannot stop the files.
	var writers sync.WaitGroup
	writers.Go(func() { drain(r.queue, r.stop, r.store()) })
	if o.Log != nil {
		r.lines = make(chan step, queued)
		writers.Go(func() {
			drain(r.lines, r.stop, func(s step) {
				o.Log.LogAttrs(context.Background(), slog.LevelInfo, s.name, slog.String("request_id", s.request),
					slog.String("trace", hex.EncodeToString(s.trace[:])), slog.String("outcome", s.outcome),
					slog.Int64("ms", s.took.Milliseconds()))
			})
		})
	}
	go func() {
		writers.Wait()
		close(r.done)
	}()
	return r
}

// drain hands queued steps to take until stop, then the ones still queued.
func drain(queue <-chan step, stop <-chan struct{}, take func(step)) {
	for {
		select {
		case s := <-queue:
			take(s)
		case <-stop:
			for {
				select {
				case s := <-queue:
					take(s)
				default:
					return
				}
			}
		}
	}
}

// Keep names the private folder for the record files, once the program
// knows that it has one. Steps that ended before are counted only.
func (r *Recorder) Keep(dir string) {
	if r != nil {
		r.dir.Store(&dir)
	}
}

// Close stores what is queued and stops. Steps that end later are counted
// and not stored.
func (r *Recorder) Close() {
	if r == nil {
		return
	}
	r.once.Do(func() { close(r.stop) })
	select {
	case <-r.done:
	case <-time.After(2 * time.Second):
	}
}

// store returns what the one writer of the files does with a step. The
// file stays open for the life of the program.
func (r *Recorder) store() func(step) {
	var file *os.File
	var size int64
	var again time.Time
	var dir string
	open := func() {
		if file != nil || dir == "" || time.Now().Before(again) {
			return
		}
		// A folder that cannot be written is tried again later, not at
		// every record. Opening never waits: a pipe that nobody reads
		// in place of the file is an error, not a wait.
		again = time.Now().Add(10 * time.Second)
		if os.MkdirAll(dir, 0o700) != nil {
			return
		}
		f, err := os.OpenFile(filepath.Join(dir, current), os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
		if err != nil {
			return
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			_ = f.Close()
			return
		}
		file, size = f, info.Size()
	}
	return func(s step) {
		if file == nil {
			dir = *r.dir.Load()
		}
		if dir == "" {
			return
		}
		open()
		if file != nil && size+int64(len(s.line)) > MaxFileBytes {
			_ = file.Close()
			file = nil
			if os.Rename(filepath.Join(dir, current), filepath.Join(dir, older)) == nil {
				again = time.Time{}
				open()
			}
		}
		if file == nil {
			r.dropped.Add(1)
			return
		}
		n, err := file.Write(s.line)
		size += int64(n)
		if err != nil {
			_ = file.Close()
			file = nil
			r.dropped.Add(1)
		}
	}
}

type scopeKey struct{}

type scope struct {
	r       *Recorder
	trace   TraceID
	span    SpanID
	request string
	traced  bool
}

// Into gives the work under ctx a recorder.
func Into(ctx context.Context, r *Recorder) context.Context {
	s, _ := ctx.Value(scopeKey{}).(scope)
	s.r = r
	return context.WithValue(ctx, scopeKey{}, s)
}

// All reports whether the work under ctx keeps a record of every step, so
// that a program it starts can be told to do the same.
func All(ctx context.Context) bool {
	s, _ := ctx.Value(scopeKey{}).(scope)
	return s.r != nil && s.r.all
}

// Request is the ID of the request that the work under ctx is for.
func Request(ctx context.Context) string {
	s, _ := ctx.Value(scopeKey{}).(scope)
	return s.request
}

func newSpanID() (id SpanID) {
	_, _ = rand.Read(id[:])
	return id
}

// Begin starts a step of the request that ctx works for. Without one, the
// step starts a trace of its own.
func Begin(ctx context.Context, name string) (context.Context, *Span) {
	s, _ := ctx.Value(scopeKey{}).(scope)
	if s.r == nil {
		return ctx, nil
	}
	if !s.traced {
		_, _ = rand.Read(s.trace[:])
	}
	return s.begin(ctx, name, s.span, newSpanID())
}

// Root starts the first step that this program takes for a request. The
// trace and the step's own ID come from what both ends of the request
// already know. A zero id is replaced by a new one.
func Root(ctx context.Context, name, request string, trace TraceID, id SpanID) (context.Context, *Span) {
	s, _ := ctx.Value(scopeKey{}).(scope)
	if s.r == nil {
		return ctx, nil
	}
	if id == (SpanID{}) {
		id = newSpanID()
	}
	s.trace, s.request = trace, safe(request)
	return s.begin(ctx, name, SpanID{}, id)
}

func (s scope) begin(ctx context.Context, name string, parent, id SpanID) (context.Context, *Span) {
	span := &Span{r: s.r, trace: s.trace, id: id, parent: parent, name: safe(name), request: s.request, start: time.Now()}
	s.span, s.traced = id, true
	return context.WithValue(ctx, scopeKey{}, s), span
}

// Number adds a measurement to the step.
func (s *Span) Number(key string, n int64) *Span {
	if s != nil && len(s.attrs) < maxAttrs {
		s.attrs = append(s.attrs, attr{key: safe(key), n: n})
	}
	return s
}

// Word adds an ID, a name or a code to the step. Anything else is stored
// as the word invalid.
func (s *Span) Word(key, value string) *Span {
	if s != nil && len(s.attrs) < maxAttrs {
		s.attrs = append(s.attrs, attr{key: safe(key), word: safe(value), text: true})
	}
	return s
}

// Link points at a step in another program's trace: the one that the far
// end starts for the same exchange.
func (s *Span) Link(trace TraceID, span SpanID) *Span {
	if s != nil {
		s.linked, s.toTrace, s.toSpan = true, trace, span
	}
	return s
}

// End finishes the step with a one-word outcome. The word ok means that it
// did what was asked. Only the first call counts.
func (s *Span) End(outcome string) {
	if s == nil || s.ended.Swap(true) {
		return
	}
	end := time.Now()
	took := end.Sub(s.start)
	outcome = safe(outcome)
	if outcome == "" {
		outcome = "invalid"
	}
	s.r.count(s.name, outcome, took)
	notable := outcome != "ok" || took >= Slow
	if !notable && !s.r.all {
		return
	}
	done := step{line: s.line(end, outcome), name: s.name, request: s.request, trace: s.trace, outcome: outcome, took: took}
	select {
	case s.r.queue <- done:
	default:
		s.r.dropped.Add(1)
	}
	if notable && s.r.lines != nil {
		select {
		case s.r.lines <- done:
		default:
		}
	}
}
