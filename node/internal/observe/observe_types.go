package observe

import (
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// MaxFileBytes is the size at which the newer of the two record files
	// becomes the older one. A folder never holds more than twice this.
	MaxFileBytes = 1 << 20
	// Slow is how long a step may take before it is kept even when it
	// ended well.
	Slow = time.Second

	current, older = "steps.jsonl", "steps.old.jsonl"
	queued         = 256
	maxSeries      = 512
	maxAttrs       = 8
)

// TraceID names everything that was done for one request. SpanID names one
// step of it.
type (
	TraceID [16]byte
	SpanID  [8]byte
)

// Options say where a recorder keeps its records.
type Options struct {
	// Service is the kind of program: node or clone.
	Service string
	// Dir is the private folder for the record files. Empty keeps none
	// until Keep names one.
	Dir string
	// Log gets a line for every step that failed or was slow. May be nil.
	Log *slog.Logger
	// All keeps every step in the files, not only the failed and slow ones.
	All bool
}

// Recorder takes finished steps. A nil recorder takes them and does nothing.
type Recorder struct {
	service string
	all     bool
	queue   chan step
	lines   chan step // nil without a log
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
	dropped atomic.Uint64
	dir     atomic.Pointer[string]

	mu     sync.Mutex
	series map[[2]string]*tally
	gauges []gauge
}

type tally struct {
	count   uint64
	seconds float64
}

type gauge struct {
	name, help string
	read       func() float64
}

type attr struct {
	key  string
	word string
	n    int64
	text bool
}

// Span is one step that has started. A nil span takes everything and keeps
// nothing, so a caller never asks whether records are kept.
type Span struct {
	r       *Recorder
	trace   TraceID
	id      SpanID
	parent  SpanID
	name    string
	request string
	start   time.Time
	attrs   []attr
	linked  bool
	toTrace TraceID
	toSpan  SpanID
	ended   atomic.Bool
}

// step is a finished span, ready to store.
type step struct {
	line    []byte
	name    string
	request string
	trace   TraceID
	outcome string
	took    time.Duration
}

// Step is a stored record as a reader gets it back.
type Step struct {
	Service, Name, Request, Outcome string
	Trace, Span, Parent             string
	LinkTrace, LinkSpan             string
	Start, End                      time.Time
	Words                           map[string]string
	Numbers                         map[string]int64
}
