package observe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ErrMetrics refuses an address for the counts that is not on this computer.
var ErrMetrics = errors.New("metrics address is not a loopback address with a port")

var gaugeName = regexp.MustCompile(`^bunker_[a-z][a-z_]{0,62}$`)

func (r *Recorder) count(name, outcome string, took time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := [2]string{name, outcome}
	t := r.series[key]
	if t == nil {
		// Names and outcomes are fixed words, so this is never reached by
		// honest callers. It keeps a mistake from growing without end.
		if len(r.series) >= maxSeries {
			key = [2]string{"other", "other"}
		}
		if t = r.series[key]; t == nil {
			t = &tally{}
			r.series[key] = t
		}
	}
	t.count++
	t.seconds += took.Seconds()
}

// Gauge adds a measurement that is read each time the counts are asked for.
// The reader must not wait for anything.
func (r *Recorder) Gauge(name, help string, read func() float64) {
	if r == nil || read == nil || !gaugeName.MatchString(name) || strings.ContainsAny(help, "\n\\") {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gauges = append(r.gauges, gauge{name, help, read})
}

// Dropped is how many records could not be queued or stored.
func (r *Recorder) Dropped() uint64 {
	if r == nil {
		return 0
	}
	return r.dropped.Load()
}

// WriteMetrics writes the counts in the Prometheus text format.
func (r *Recorder) WriteMetrics(w io.Writer) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	keys := make([][2]string, 0, len(r.series))
	for k := range r.series {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [2]string) int { return strings.Compare(a[0]+"\x00"+a[1], b[0]+"\x00"+b[1]) })
	tallies := make([]tally, len(keys))
	for i, k := range keys {
		tallies[i] = *r.series[k]
	}
	gauges := slices.Clone(r.gauges)
	r.mu.Unlock()

	var b strings.Builder
	b.WriteString("# HELP bunker_steps_total Finished steps of this node's work, by how they ended.\n# TYPE bunker_steps_total counter\n")
	for i, k := range keys {
		fmt.Fprintf(&b, "bunker_steps_total{step=%q,outcome=%q} %d\n", k[0], k[1], tallies[i].count)
	}
	b.WriteString("# HELP bunker_step_seconds_total Time spent in finished steps.\n# TYPE bunker_step_seconds_total counter\n")
	for i, k := range keys {
		fmt.Fprintf(&b, "bunker_step_seconds_total{step=%q,outcome=%q} %g\n", k[0], k[1], tallies[i].seconds)
	}
	fmt.Fprintf(&b, "# HELP bunker_records_dropped_total Records that could not be queued or stored.\n# TYPE bunker_records_dropped_total counter\nbunker_records_dropped_total %d\n", r.dropped.Load())
	for _, g := range gauges {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", g.name, g.help, g.name, g.name, g.read())
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Serve answers GET /metrics at a loopback address until ctx ends. Nothing
// else is served, and no other computer can ask.
func (r *Recorder) Serve(ctx context.Context, addr string) error {
	at, err := netip.ParseAddrPort(addr)
	if r == nil || err != nil || !at.Addr().IsLoopback() || at.Port() == 0 {
		return ErrMetrics
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", at.String())
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, q *http.Request) {
		// A web page that reaches this port under another name is refused.
		if q.Host != at.String() {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = r.WriteMetrics(w)
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	go func() { _ = server.Serve(listener) }()
	return nil
}
