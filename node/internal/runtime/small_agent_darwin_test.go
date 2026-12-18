//go:build integration && darwin && arm64 && cgo

package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

// Real workers in one scheduler, planned by what they were measured to use.

// budgetOf is capacityOf with room for many jobs.
func budgetOf(t *testing.T, memory uint64, jobs uint32) *scheduler.Scheduler {
	t.Helper()
	s, err := scheduler.New(settings.Limits{MaxJobs: jobs, MemoryBytes: memory, StorageBytes: 1 << 40})
	if err != nil {
		t.Fatal(err)
	}
	update := func() error {
		return s.Update(scheduler.Sample{ObservedAt: time.Now(), FreeMemoryBytes: 2 * memory, FreeDiskBytes: 2 << 40,
			PowerKnown: true, SleepKnown: true, PressureKnown: true})
	}
	if err := update(); err != nil {
		t.Fatal(err)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				_ = update()
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
	return s
}

// spinAgent counts down from the number in its four-byte input, then
// replies with its page count, like growAgent.
func spinAgent() []byte {
	handle := slices.Concat(
		[]byte{1, 1, 0x7f},
		[]byte{0x20, 5, 0x28, 0, 0, 0x21, 13}, // n = load(payload)
		[]byte{0x02, 0x40, 0x03, 0x40},
		[]byte{0x20, 13, 0x45, 0x0d, 1}, // leave when n == 0
		[]byte{0x20, 13, 0x41, 1, 0x6b, 0x21, 13},
		[]byte{0x0c, 0, 0x0b, 0x0b},
		i32Const(resultAt), []byte{0x3f, 0, 0x36, 2, 64},
		answer(resultAt+64, 4), []byte{0x0b},
	)
	return agentCore{pages: 17, handle: handle}.encode()
}

var localWorkload = sha256.Sum256([]byte("bunker/local-agent/v1"))

// spin sends one request with room to run for seconds, as RunWithin would
// with a 512 MiB grant.
func spin(ctx context.Context, r *LocalRunner, capacity *scheduler.Scheduler, program []byte, digest [32]byte, n uint32) error {
	limits := policy.Limits{InputBytes: 256 << 10, ReplyBytes: 64 << 10, WasmMemoryBytes: 512 << 20, Fuel: 1_000_000_000, WallMS: 10_000}
	grant := invocationGrant{Workload: localWorkload, Component: digest, Event: wire.Event_KIND_REQUEST, Limits: limits}
	id := rand.Text()
	result, err := r.s.supervise(ctx, capacity, grant, &wire.Invoke{
		RequestId: id, Component: program, ComponentSha256: digest[:],
		Event:  &wire.Event{Kind: grant.Event, Id: id, Route: "spin", Payload: pages(n)},
		Limits: &wire.Limits{WasmMemoryBytes: limits.WasmMemoryBytes, Fuel: limits.Fuel, WallMs: limits.WallMS, ReplyBytes: limits.ReplyBytes},
	})
	if err != nil {
		return err
	}
	if !bytes.Equal(result.GetDecision().GetReply(), pages(17)) {
		return errors.New("wrong reply " + result.GetFailure().String())
	}
	return nil
}

func peakOf(r *LocalRunner, digest [32]byte) uint64 {
	r.s.plans.mu.Lock()
	defer r.s.plans.mu.Unlock()
	return r.s.plans.peaks[workloadKey{localWorkload, digest}]
}

// watch records the most jobs the scheduler held at once and what it held
// then, until stop is closed.
type watch struct {
	most    scheduler.Stats
	stopped chan struct{}
}

func watchStats(capacity *scheduler.Scheduler, stop <-chan struct{}) *watch {
	w := &watch{stopped: make(chan struct{})}
	go func() {
		defer close(w.stopped)
		for {
			if s := capacity.Stats(); s.ActiveJobs > w.most.ActiveJobs || (s.ActiveJobs == w.most.ActiveJobs && s.SpareBytes > w.most.SpareBytes) {
				w.most = s
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	return w
}

// calibrate finds a count that keeps one worker busy for about want.
func calibrate(t *testing.T, r *LocalRunner, capacity *scheduler.Scheduler, program []byte, digest [32]byte, want time.Duration) uint32 {
	t.Helper()
	const probe = 20_000_000
	start := time.Now()
	if err := spin(t.Context(), r, capacity, program, digest, probe); err != nil {
		t.Fatal("calibrate", err)
	}
	took := time.Since(start)
	n := uint32(min(float64(probe)*want.Seconds()/took.Seconds(), 110_000_000))
	t.Logf("%d turns took %v, using %d", probe, took, n)
	return n
}

// A small agent with a 512 MiB grant reserved 576 MiB and more for each
// request, so a 1 GiB budget ran one at a time. Planned by its measured use
// with one shared spare, many run at once. The next one is refused, and the
// running ones all finish.
func TestSmallAgentsShareABudget(t *testing.T) {
	worker, pin := buildUnderTest(t)
	const budget = 1 << 30
	capacity, profile := budgetOf(t, budget, 64), scratch(t)
	r := NewLocalRunner(worker, pin, profile)
	program, digest := packAgent(t, spinAgent())
	if err := spin(t.Context(), r, capacity, program, digest, 1); err != nil {
		t.Fatal("first request", err)
	}
	limit := uint64(512<<20+workerOverhead) + uint64(storedSize(t, profile))
	n := calibrate(t, r, capacity, program, digest, 2*time.Second)
	peak := peakOf(r, digest)
	plan := r.s.plans.plan(workloadKey{localWorkload, digest}, limit)
	t.Logf("worker peak %.1f MiB, plan %d MiB, limit %d MiB (reserved before this change: %d MiB)", float64(peak)/(1<<20), plan>>20, limit>>20, limit>>20)
	if peak == 0 || plan != max(leastPlan, (peak+peak/4+1<<20-1)>>20<<20) || plan >= limit {
		t.Fatal("plan does not follow the measured peak", peak, plan)
	}

	// One request holds its plan and the spare up to its limit.
	stop := make(chan struct{})
	w := watchStats(capacity, stop)
	if err := spin(t.Context(), r, capacity, program, digest, n/4); err != nil {
		t.Fatal(err)
	}
	close(stop)
	<-w.stopped
	if w.most.ActiveJobs != 1 || w.most.MemoryBytes != plan || w.most.SpareBytes != limit-plan {
		t.Fatalf("one request held %+v", w.most)
	}

	fit := int((budget - (limit - plan)) / plan)
	stop = make(chan struct{})
	w = watchStats(capacity, stop)
	errs := make([]error, fit+2)
	took := make([]time.Duration, len(errs))
	var group sync.WaitGroup
	for i := range errs {
		group.Go(func() {
			start := time.Now()
			errs[i] = spin(t.Context(), r, capacity, program, digest, n)
			took[i] = time.Since(start)
		})
	}
	group.Wait()
	close(stop)
	<-w.stopped
	served, full := 0, 0
	for i, err := range errs {
		switch {
		case err == nil:
			served++
		case errors.Is(err, scheduler.ErrCapacity):
			full++
		default:
			t.Errorf("request %d after %v: %v", i, took[i], err)
		}
	}
	slices.Sort(took)
	t.Logf("%d at once in %d MiB: %d served, %d refused as full; most held %d jobs, %d MiB planned and a %d MiB spare; times %v to %v",
		len(errs), budget>>20, served, full, w.most.ActiveJobs, w.most.MemoryBytes>>20, w.most.SpareBytes>>20, took[0], took[len(took)-1])
	if served != fit || full != 2 || int(w.most.ActiveJobs) != fit || w.most.MemoryBytes != uint64(fit)*plan || w.most.SpareBytes != limit-plan {
		t.Fatalf("want %d served at once and 2 refused", fit)
	}
	if s := capacity.Stats(); s.ActiveJobs != 0 || s.MemoryBytes != 0 || s.SpareBytes != 0 {
		t.Fatal("leaked a reservation", s)
	}
}

// A program that grows to its whole 512 MiB grant the first time it runs is
// planned at 64 MiB and runs on the spare, beside small requests of the same
// program. Afterwards it is planned at its limit.
func TestFirstLargeRequestRunsOnTheSpare(t *testing.T) {
	worker, pin := buildUnderTest(t)
	const budget, grant = 1 << 30, 512 << 20
	capacity, profile := budgetOf(t, budget, 64), scratch(t)
	r := NewLocalRunner(worker, pin, profile)
	program, digest := packAgent(t, growAgent())
	run := func(want uint32) error {
		reply, err := r.RunWithin(t.Context(), capacity, grant, 64<<10, program, digest, "grow", pages(want))
		if err == nil && !bytes.Equal(reply, pages(want)) {
			err = errors.New("wrong reply")
		}
		return err
	}
	stop := make(chan struct{})
	w := watchStats(capacity, stop)
	big := make(chan error, 1)
	start := time.Now()
	go func() { big <- run(grant>>16 - 1) }()
	// Wait for the large request itself, after the compile: it is the one
	// with a spare.
	for capacity.Stats().SpareBytes == 0 {
		select {
		case err := <-big:
			t.Fatal("large request ended before it was seen", err)
		case <-time.After(time.Millisecond):
		}
	}
	first := capacity.Stats()
	// Four callers send small requests until the large one is done.
	var small, failed atomic.Int32
	finished := make(chan struct{})
	var callers sync.WaitGroup
	for range 4 {
		callers.Go(func() {
			for {
				select {
				case <-finished:
					return
				default:
				}
				if err := run(17); err != nil {
					failed.Add(1)
					t.Error("small request beside the large one", err)
				} else {
					small.Add(1)
				}
			}
		})
	}
	bigErr := <-big
	took := time.Since(start)
	close(finished)
	callers.Wait()
	close(stop)
	<-w.stopped
	limit := uint64(grant+workerOverhead) + uint64(storedSize(t, profile))
	peak := peakOf(r, digest)
	t.Logf("large first request: %v in %v, held %d MiB planned and a %d MiB spare, worker peak %d MiB; %d small requests beside it, %d failed; most at once %d jobs (%d MiB planned, %d MiB spare)",
		bigErr, took, first.MemoryBytes>>20, first.SpareBytes>>20, peak>>20, small.Load(), failed.Load(), w.most.ActiveJobs, w.most.MemoryBytes>>20, w.most.SpareBytes>>20)
	if bigErr != nil || first.MemoryBytes != firstPlan || first.SpareBytes != limit-firstPlan || peak < grant-(32<<20) {
		t.Fatal("large first request", bigErr)
	}
	if small.Load() == 0 || w.most.ActiveJobs < 2 {
		t.Fatal("no small request ran beside the large one")
	}
	if got := r.s.plans.plan(workloadKey{localWorkload, digest}, limit); got != limit {
		t.Fatal("next request not planned at its limit", got>>20)
	}

	// Planned at its limit, two requests no longer fit in 1 GiB. The one
	// that is admitted still answers.
	stop = make(chan struct{})
	w = watchStats(capacity, stop)
	errs := make([]error, 2)
	var group sync.WaitGroup
	for i, want := range []uint32{grant>>16 - 1, 17} {
		group.Go(func() { errs[i] = run(want) })
	}
	group.Wait()
	close(stop)
	<-w.stopped
	t.Logf("large and small at once after: %v; most held %d jobs, %d MiB planned, %d MiB spare", errs, w.most.ActiveJobs, w.most.MemoryBytes>>20, w.most.SpareBytes>>20)
	if w.most.MemoryBytes > limit || w.most.SpareBytes != 0 || (errs[0] != nil && errs[1] != nil) {
		t.Fatal("planned at its limit", errs)
	}
	for _, err := range errs {
		if err != nil && !errors.Is(err, scheduler.ErrCapacity) {
			t.Fatal(err)
		}
	}
	if _, quarantined := r.s.history.counts(); quarantined != 0 {
		t.Fatal("quarantined")
	}
}

// Many requests at once slow down copying, checking and starting the worker.
// A request that misses the watchdog before its guest had its whole time is
// not the program's fault, so the program is not quarantined.
func TestBusyMachineDoesNotQuarantine(t *testing.T) {
	worker, pin := buildUnderTest(t)
	count := 64
	if s := os.Getenv("BUNKER_LOAD_REQUESTS"); s != "" {
		var err error
		if count, err = strconv.Atoi(s); err != nil || count < 1 || count > 256 {
			t.Fatal("BUNKER_LOAD_REQUESTS")
		}
	}
	program, digest := packAgent(t, growAgent())
	// A runner that keeps its worker copy starts them all in time. A copy for
	// each launch, as the paper index and the validator still use, waits for
	// macOS to examine every new file and leaves many requests late.
	for _, kept := range []bool{true, false} {
		t.Run(map[bool]string{true: "kept copy", false: "copy for each launch"}[kept], func(t *testing.T) {
			busyRunner(t, worker, pin, program, digest, count, kept)
		})
	}
}

func busyRunner(t *testing.T, worker string, pin [32]byte, program []byte, digest [32]byte, count int, kept bool) {
	capacity, profile := budgetOf(t, uint64(count)*leastPlan+(1<<30), uint32(count)), scratch(t)
	r := NewLocalRunner(worker, pin, profile)
	if !kept {
		r.s.image.shared = nil
	}
	run := func() error {
		reply, err := r.RunWithin(t.Context(), capacity, 512<<20, 64<<10, program, digest, "grow", pages(17))
		if err == nil && !bytes.Equal(reply, pages(17)) {
			err = errors.New("wrong reply")
		}
		return err
	}
	if err := run(); err != nil {
		t.Fatal("first request", err)
	}
	for round := range 2 {
		errs := make([]error, count)
		took := make([]time.Duration, count)
		gate := make(chan struct{})
		var group sync.WaitGroup
		for i := range errs {
			group.Go(func() {
				<-gate
				start := time.Now()
				errs[i] = run()
				took[i] = time.Since(start)
			})
		}
		close(gate)
		group.Wait()
		served, full, late, other := 0, 0, 0, 0
		for i, err := range errs {
			switch {
			case err == nil:
				served++
			case errors.Is(err, scheduler.ErrCapacity):
				full++
			case errors.Is(err, ErrWatchdog):
				late++
			default:
				other++
				t.Logf("request %d after %v: %v", i, took[i], err)
			}
		}
		slices.Sort(took)
		strikes, quarantined := r.s.history.counts()
		t.Logf("round %d, %d at once: %d served, %d refused as full, %d past the watchdog, %d other; times %v, median %v, %v; strikes %d, quarantined %d",
			round+1, count, served, full, late, other, took[0], took[count/2], took[count-1], strikes, quarantined)
		if quarantined != 0 {
			t.Fatal("a busy machine quarantined the program")
		}
		if kept && served != count {
			t.Fatal("a runner with a kept copy did not serve every request")
		}
	}
	if err := run(); err != nil {
		t.Fatal("a single request after the load", err)
	}
}
