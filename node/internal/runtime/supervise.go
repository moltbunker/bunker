package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/observe"
	"bunker.local/node/internal/rpc"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
)

var (
	ErrWorker     = errors.New("worker failed before a clean exit")
	ErrProtocol   = errors.New("worker channel violation")
	ErrInvocation = errors.New("invocation exceeds engine contract")
)

const (
	// Covers staging, handshaking, validation, compilation and process exit.
	setupAllowance = 5 * time.Second
	// The least a worker may use before it is stopped, however small its
	// grant. What is reserved for it follows its measured use instead.
	workerReservation = 512 << 20
	// The worker process and engine beside the guest's own memory.
	workerOverhead = 64 << 20
	// All of a 32-bit linear memory. A grant is usually far lower.
	maxGuestMemory = 4 << 30
	maxReplyBytes  = 1 << 20
)

// workerMemory is the most one request may use: the guest's full grant, the
// mapped compiled form and the worker itself.
func workerMemory(grant uint64, form *compiledForm) uint64 {
	need := grant + workerOverhead
	if form != nil {
		need += uint64(form.info.Size())
	}
	return max(need, workerReservation)
}

func admissible(req *wire.Invoke) bool {
	if req == nil || req.Event == nil || req.Limits == nil {
		return false
	}
	l, event := req.Limits, req.Event
	return len(req.RequestId) > 0 && len(req.RequestId) <= 128 &&
		len(req.Component) > 0 && len(req.Component) <= maxPortable && len(req.ComponentSha256) == 32 &&
		len(event.Id) > 0 && len(event.Id) <= 128 && len(event.Route) <= 256 && len(event.Payload) <= 262144 &&
		len(event.GetCausedBy()) <= 128 && len(req.Snapshot) <= int(l.StateBytes) &&
		l.WasmMemoryBytes > 0 && l.WasmMemoryBytes <= maxGuestMemory && l.Fuel > 0 && l.Fuel <= 1000000000 &&
		l.WallMs > 0 && l.WallMs <= 30000 && l.ReplyBytes <= maxReplyBytes && l.StateBytes <= 1<<20 &&
		l.EffectsPerEvent <= rpc.MaxEffects
}

// supervise is private to the launch path. It returns a checked proposal,
// never a state change. The caller owns req and grant until completion.
func (s *supervisor) supervise(parent context.Context, capacity *scheduler.Scheduler, grant invocationGrant, req *wire.Invoke) (*wire.Result, error) {
	if capacity == nil || !grant.accepts(req) {
		return nil, ErrInvocation
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if capacity.ActiveHealth().MemoryPressure {
		return nil, ErrPressure
	}
	// Compiling has its own allowance and reservation, before this request's.
	form, err := s.stored(parent, capacity, grant, req.Component)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeoutCause(parent, setupAllowance+time.Duration(req.Limits.WallMs)*time.Millisecond, ErrWatchdog)
	defer cancel()

	// Caller cancellation kills the child. Keep the reservation until it has
	// actually been waited on and its private staging directory removed.
	limit := workerMemory(req.Limits.WasmMemoryBytes, form)
	slot, err := capacity.Reserve(context.WithoutCancel(ctx), scheduler.Job{
		ID: req.RequestId, MemoryBytes: s.plans.plan(workloadKey{grant.Workload, grant.Component}, limit),
		LimitBytes: limit, StorageBytes: maxBinaryBytes,
	})
	if err != nil {
		return nil, err
	}
	defer slot.Release()
	return s.run(ctx, capacity, grant, req, form)
}

// The caller owns a scheduler reservation and an absolute deadline through
// the final worker exit and cleanup.
func (s *supervisor) superviseReserved(ctx context.Context, capacity *scheduler.Scheduler, grant invocationGrant, req *wire.Invoke) (*wire.Result, error) {
	return s.run(ctx, capacity, grant, req, nil)
}

// With a stored form the worker receives that open file in place of the
// program bytes. The reply is still checked against the full request.
func (s *supervisor) run(ctx context.Context, capacity *scheduler.Scheduler, grant invocationGrant, req *wire.Invoke, form *compiledForm) (result *wire.Result, err error) {
	_, bounded := ctx.Deadline()
	if !bounded || capacity == nil || !grant.accepts(req) {
		return nil, ErrInvocation
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var peak uint64
	// The worker answers with the ID it was given. The record ties that ID
	// to the request this run is for.
	ctx, span := observe.Begin(ctx, "worker.run")
	span.Word("worker_request", req.RequestId).Number("wall_ms", int64(req.Limits.WallMs))
	defer func() { span.Number("peak_bytes", int64(peak)).End(Outcome(result, err)) }()
	key := workloadKey{grant.Workload, grant.Component}
	if err := s.history.begin(key); err != nil {
		return nil, err
	}
	image, sent := s.image, req
	image.memory = workerMemory(req.Limits.WasmMemoryBytes, form)
	var handed atomic.Int64
	image.peak = &peak
	if form != nil {
		image.compiled = form.file
		sent = &wire.Invoke{
			RequestId: req.RequestId, ComponentSha256: req.ComponentSha256, Limits: req.Limits, Event: req.Event,
			Revision: req.Revision, Snapshot: req.Snapshot, PreparedBytes: uint64(form.info.Size()),
		}
	}
	defer func() {
		s.plans.record(key, peak)
		status := classify(result, err)
		// The watchdog also covers copying, checking and starting the worker,
		// which a busy machine slows down. Only a guest that had its whole
		// time after the request reached it is at fault.
		if errors.Is(err, ErrWatchdog) && !errors.Is(err, ErrMemory) && !hadItsTime(handed.Load(), req.Limits.WallMs, time.Now()) {
			status = neutral
		}
		// The worker refused this machine's own stored form. That is no
		// fault of the program. Compile again next time.
		if form != nil && err == nil && result.GetFailure() == wire.Failure_FAILURE_INVALID_ARTIFACT {
			status = neutral
			s.compiled.drop(grant.Component, form)
		}
		s.history.finish(key, status)
	}()
	return guardedExchange(ctx, capacity, image, func(input io.WriteCloser, output io.Reader) (*wire.Result, error) {
		var challenge [40]byte
		rand.Read(challenge[:])
		generation := binary.BigEndian.Uint64(challenge[:8])
		if generation == 0 {
			generation = 1
		}
		return exchangeNoting(input, output, generation, challenge[8:], grant, req, sent, func() { handed.Store(time.Now().UnixNano()) })
	})
}

// hadItsTime reports whether a request was with the worker for the guest's
// whole deadline. handed is when it was written, in Unix nanoseconds, or 0.
func hadItsTime(handed int64, wallMs uint32, now time.Time) bool {
	return handed != 0 && now.Sub(time.Unix(0, handed)) >= time.Duration(wallMs)*time.Millisecond
}

// Both the packer and the invocation worker need the same watchdog and
// process isolation. Their input channels and authority remain distinct.
type exchangeFunc[T any] func(io.WriteCloser, io.Reader) (*T, error)

func guardedExchange[T any](ctx context.Context, capacity *scheduler.Scheduler, image workerImage, talk exchangeFunc[T]) (*T, error) {
	deadline, bounded := ctx.Deadline()
	if !bounded || capacity == nil || talk == nil {
		return nil, ErrInvocation
	}
	start := time.Now()
	origin, known := monitor.ContinuousTime()
	if !known {
		return nil, scheduler.ErrSample
	}
	check := func() error {
		health := capacity.ActiveHealth()
		current, ok := monitor.ContinuousTime()
		if !ok {
			return scheduler.ErrSample
		}
		return workerHealth(start, deadline, time.Now(), current-origin, health)
	}
	// Go timers can pause during suspend. Cancel a running process promptly
	// on resume, and recheck synchronously before every start and on exit
	// in case a decision arrives before the next timer tick.
	run, cancel := context.WithCancel(ctx)
	stopped := make(chan error, 1)
	go watchWorker(run, cancel, check, stopped)
	result, err := retryStart(run, func() (*T, error) {
		if err := check(); err != nil {
			return nil, err
		}
		return attempt(run, image, check, talk)
	})
	cancel()
	interrupted := <-stopped
	if ctx.Err() != nil {
		if errors.Is(context.Cause(ctx), ErrWatchdog) {
			return nil, errors.Join(err, ctx.Err(), ErrWatchdog)
		}
		return nil, errors.Join(err, ctx.Err())
	}
	if interrupted != nil {
		return nil, errors.Join(interrupted, err)
	}
	if err != nil {
		return nil, err
	}
	if err := check(); err != nil {
		return nil, err
	}
	return result, nil
}

// Check the absolute caller deadline and the elapsed budget independently.
// Losing time to system sleep is not a guest watchdog violation. Draining,
// battery operation and a full scheduler only restrict new admissions.
func workerHealth(start, deadline, now time.Time, elapsed time.Duration, health scheduler.HostHealth) error {
	if elapsed < 0 || now.Before(start) || now.Round(0).Before(start.Round(0)) {
		return scheduler.ErrSample
	}
	if elapsed >= deadline.Sub(start) || !now.Before(deadline) || !now.Round(0).Before(deadline.Round(0)) {
		return context.DeadlineExceeded
	}
	if !health.Fresh {
		return scheduler.ErrSample
	}
	if health.Sleeping || elapsed-now.Sub(start) > monitor.WakeThreshold {
		return scheduler.ErrPaused
	}
	if health.MemoryPressure {
		return ErrPressure
	}
	return nil
}

func watchWorker(ctx context.Context, cancel context.CancelFunc, check func() error, stopped chan<- error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			stopped <- nil
			return
		case <-ticker.C:
			if err := check(); err != nil {
				cancel()
				stopped <- err
				return
			}
		}
	}
}

var errBusy = errors.New("transient process admission failure")

// A transient fork failure is safe to retry exactly once. Once a process
// exists, never replay the invocation on timeout, crash or malformed output.
func retryStart[T any](ctx context.Context, start func() (*T, error)) (*T, error) {
	res, err := start()
	if err != errBusy {
		return res, err
	}
	var jitter [1]byte
	rand.Read(jitter[:])
	delay := time.NewTimer(time.Duration(10+int(jitter[0])%41) * time.Millisecond)
	defer delay.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-delay.C:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return start()
	}
}

func processLimit(usage *processUsage) error { return memoryLimit(usage, workerReservation) }

func memoryLimit(usage *processUsage, limit uint64) error {
	if usage.OOMKills != 0 || usage.PeakMemoryBytes > limit || usage.PeakRSSBytes > limit {
		return ErrMemory
	}
	return nil
}

func attempt[T any](parent context.Context, w workerImage, health func() error, talk exchangeFunc[T]) (res *T, err error) {
	ctx, kill := context.WithCancel(parent)
	defer kill()
	p, err := w.prepare(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	defer func() {
		var cleanupErr error
		if p.cleanup() != nil {
			cleanupErr = ErrIsolation
		}
		if w.peak != nil {
			*w.peak = max(*w.peak, p.usage.PeakMemoryBytes, p.usage.PeakRSSBytes)
		}
		if limit := memoryLimit(p.usage, max(w.memory, workerReservation)); cleanupErr != nil || parent.Err() != nil || limit != nil {
			res = nil
			err = errors.Join(cleanupErr, parent.Err(), limit)
		}
	}()
	// Copying and checking the local executable can span a suspend.
	// Reject this launch before creating pipes or handing off any input.
	if err := health(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !p.verify() {
		return nil, ErrIsolation
	}
	input, err := p.cmd.StdinPipe()
	if err != nil {
		return nil, ErrWorker
	}
	defer input.Close()
	output, err := p.cmd.StdoutPipe()
	if err != nil {
		return nil, ErrWorker
	}
	defer output.Close()
	if err := p.cmd.Start(); err != nil {
		if errors.Is(err, syscall.EAGAIN) {
			return nil, errBusy
		}
		return nil, ErrIsolation
	}
	stop := context.AfterFunc(ctx, func() { _ = input.Close(); _ = output.Close() })
	defer stop()
	res, err = talk(input, output)
	if err != nil {
		kill()
	}
	waitErr := p.cmd.Wait()
	if err != nil {
		return nil, err
	}
	if waitErr != nil {
		return nil, ErrWorker
	}
	return res, nil
}

// greet proves that a fresh worker of this generation answers on the pipes.
func greet(input io.Writer, output io.Reader, generation uint64, nonce []byte) error {
	hello := &wire.Frame{Major: rpc.Major, Generation: generation, Body: &wire.Frame_Hello{Hello: &wire.Hello{Nonce: nonce}}}
	if rpc.WriteFrame(input, hello) != nil {
		return ErrWorker
	}
	ready, err := rpc.ReadFrame(output, generation)
	if err != nil || !bytes.Equal(ready.GetReady().GetNonce(), nonce) {
		return ErrProtocol
	}
	return nil
}

func exchange(input io.WriteCloser, output io.Reader, generation uint64, nonce []byte, grant invocationGrant, req *wire.Invoke) (*wire.Result, error) {
	return exchangeAs(input, output, generation, nonce, grant, req, req)
}

// sent is req itself, or req without its program for a stored compiled form.
func exchangeAs(input io.WriteCloser, output io.Reader, generation uint64, nonce []byte, grant invocationGrant, req, sent *wire.Invoke) (*wire.Result, error) {
	return exchangeNoting(input, output, generation, nonce, grant, req, sent, func() {})
}

// handed runs once the worker has the whole request.
func exchangeNoting(input io.WriteCloser, output io.Reader, generation uint64, nonce []byte, grant invocationGrant, req, sent *wire.Invoke, handed func()) (*wire.Result, error) {
	if err := greet(input, output, generation, nonce); err != nil {
		return nil, err
	}
	call := &wire.Frame{Major: rpc.Major, Generation: generation, Body: &wire.Frame_Invoke{Invoke: sent}}
	if err := rpc.WriteFrame(input, call); err != nil {
		return nil, ErrProtocol
	}
	if input.Close() != nil {
		return nil, ErrWorker
	}
	handed()
	frame, err := rpc.ReadFrame(output, generation)
	if err != nil {
		return nil, ErrProtocol
	}
	if err := grant.validate(req, frame.GetResult()); err != nil {
		return nil, err
	}
	// No trailing bytes, even a truncated prefix or an otherwise valid second
	// decision. The absolute watchdog also bounds a worker withholding EOF.
	var extra [1]byte
	if n, err := io.ReadFull(output, extra[:]); n != 0 || err != io.EOF {
		return nil, ErrProtocol
	}
	return frame.GetResult(), nil
}

// Outcome is one word for how a worker run ended: ok, the worker's own
// failure code, or what the supervisor did about it.
func Outcome(result *wire.Result, err error) string {
	switch {
	case err == nil && result.GetDecision() != nil:
		return "ok"
	case err == nil && result != nil:
		return strings.ToLower(strings.TrimPrefix(result.GetFailure().String(), "FAILURE_"))
	case errors.Is(err, ErrMemory):
		return "memory"
	case errors.Is(err, ErrWatchdog):
		return "watchdog"
	case errors.Is(err, ErrPressure):
		return "pressure"
	case errors.Is(err, ErrQuarantine):
		return "quarantine"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, ErrWorker):
		return "worker"
	case errors.Is(err, ErrExecutable), errors.Is(err, ErrIsolation):
		return "unusable"
	}
	return "failed"
}
