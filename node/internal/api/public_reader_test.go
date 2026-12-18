package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// These unit tests exercise the authenticated control boundary. The reader
// implementation separately verifies signatures, contacts and live leases.
type publicReadFunc func(context.Context, string, string, []byte, [32]byte) ([]byte, error)

func (f publicReadFunc) Query(ctx context.Context, uri, route string, input []byte, pin [32]byte) ([]byte, error) {
	return f(ctx, uri, route, input, pin)
}

type localReadFunc func(context.Context, string, []byte) ([]byte, error)

func (f localReadFunc) Query(ctx context.Context, route string, input []byte) ([]byte, error) {
	return f(ctx, route, input)
}

const readGeneration = 1<<53 + 1

func publicRequest(id string) *v1.QueryPublicRequest {
	return &v1.QueryPublicRequest{
		Header: &v1.Header{Major: rpc.Major, Profile: "p", RequestId: id}, Generation: readGeneration,
		Uri:   "bunker://" + strings.Repeat("ab", 32) + "/paper-index@" + strings.Repeat("cd", 32),
		Route: v1.InvokeRequest_ROUTE_DOCUMENT, Payload: []byte("p002"), ActivationSha256: bytes.Repeat([]byte{0xef}, 32),
	}
}

func readControl(t *testing.T, reader PublicReader) (*control, context.Context) {
	t.Helper()
	c := &control{auth: &auth{generation: readGeneration}, cfg: Config{PublicReader: reader}, halt: make(chan struct{}), changed: make(chan struct{}), commits: make(chan struct{}, 1)}
	ctx := context.WithValue(t.Context(), callerKey{}, "cli-a")
	return c, context.WithValue(ctx, roleKey{}, "cli")
}

func TestPublicReadAuthProof(t *testing.T) {
	f := authSetup(t)
	const method = v1.Control_QueryPublic_FullMethodName
	for _, change := range []func(*v1.QueryPublicRequest){
		func(r *v1.QueryPublicRequest) { r.Generation++ },
		func(r *v1.QueryPublicRequest) { r.Uri += "?next" },
		func(r *v1.QueryPublicRequest) { r.Route = v1.InvokeRequest_ROUTE_SEARCH },
		func(r *v1.QueryPublicRequest) { r.Payload[3]++ },
		func(r *v1.QueryPublicRequest) { r.ActivationSha256[0] ^= 1 },
	} {
		r := publicRequest("query")
		r.Header = f.header()
		f.sign(t, "cli", method, r)
		change(r)
		if _, err := f.server.authorize(f.ctx, method, r); err != denied {
			t.Fatal("unbound query", err)
		}
	}
	r := publicRequest("query")
	r.Header = f.header()
	f.sign(t, "cli", v1.Control_Invoke_FullMethodName, r)
	if _, err := f.server.authorize(f.ctx, method, r); err != denied {
		t.Fatal("local invocation proof authorized egress")
	}
	if capabilities("cli") != 511 || capabilities("desktop") != 15 || required(method) != 0 {
		t.Fatal("status mask changed")
	}
}

func TestPublicReadUnaryDeadlines(t *testing.T) {
	const public, local = v1.Control_QueryPublic_FullMethodName, v1.Control_Invoke_FullMethodName
	for _, limit := range []time.Duration{5 * time.Second, 10 * time.Second} {
		if unaryTimeout(public, limit) != 15*time.Second || unaryTimeout(local, limit) != limit ||
			unaryTimeout(public+"/other", limit) != limit || unaryTimeout(v1.Control_Challenge_FullMethodName, limit) != limit {
			t.Fatal("public read timeout changed another method")
		}
	}
	f := authSetup(t)
	// A grant issued three seconds ago still has more than ten seconds
	// left. Its exact expiry must bound the longer network operation.
	f.clock.Advance(time.Now().Sub(f.clock.Now()) - 3*time.Second)
	expiry := f.clock.Now().Add(challengeTTL).Truncate(time.Second)
	c := &control{auth: f.server}
	for _, short := range []bool{false, true} {
		r := publicRequest("read")
		r.Header, r.Generation = f.header(), f.server.generation
		f.sign(t, "cli", public, r)
		want, callerDeadline := expiry, time.Now().Add(time.Minute)
		if short {
			want = time.Now().Add(2 * time.Second)
			callerDeadline = want
		}
		ctx, cancel := context.WithDeadline(f.ctx, callerDeadline)
		got, err := c.unary(ctx, r, &grpc.UnaryServerInfo{FullMethod: public}, func(ctx context.Context, _ any) (any, error) {
			d, ok := ctx.Deadline()
			return ok && d.Equal(want), nil
		})
		cancel()
		if err != nil || got != true {
			t.Fatal("lost caller deadline or grant expiry", err)
		}
	}
}

func TestPublicReadOptInAndReplay(t *testing.T) {
	c, ctx := readControl(t, nil)
	r := publicRequest("op")
	local := &v1.InvokeRequest{Header: r.Header, Generation: r.Generation, Route: r.Route, Payload: r.Payload}
	if got, err := c.QueryPublic(ctx, r); got != nil || err != unavailable {
		t.Fatal("default enabled", err)
	}
	localCalls, remoteCalls := 0, 0
	c.cfg.Paper = localReadFunc(func(context.Context, string, []byte) ([]byte, error) {
		localCalls++
		return []byte("local"), nil
	})
	if got, err := c.QueryPublic(ctx, r); got != nil || err != unavailable || localCalls != 0 {
		t.Fatal("public read fell back locally", err)
	}
	if got, err := c.Invoke(ctx, local); err != nil || string(got.Reply) != "local" {
		t.Fatal("local-only read", err)
	}
	c.cfg.Paper = nil
	reply := []byte("remote")
	c.cfg.PublicReader = publicReadFunc(func(_ context.Context, uri, route string, input []byte, pin [32]byte) ([]byte, error) {
		remoteCalls++
		if uri != r.Uri || route != "document" || string(input) != "p002" || pin != [32]byte(r.ActivationSha256) {
			return nil, errors.New("changed request")
		}
		clear(input)
		return reply, nil
	})
	if got, err := c.QueryPublic(ctx, r); got != nil || err != duplicateInvocation {
		t.Fatal("reused local operation ID")
	}
	r.Header.RequestId = "next"
	if got, err := c.Invoke(ctx, local); got != nil || err != unavailable || remoteCalls != 0 {
		t.Fatal("local invocation went outbound", err)
	}
	got, err := c.QueryPublic(ctx, r)
	if err != nil || got.RequestId != "next" || got.Generation != readGeneration || !bytes.Equal(got.ReleaseSha256, bytes.Repeat([]byte{0xcd}, 32)) ||
		!bytes.Equal(got.ActivationSha256, r.ActivationSha256) || string(r.Payload) != "p002" {
		t.Fatal("incorrect response binding", err)
	}
	clear(reply)
	clear(r.ActivationSha256)
	if string(got.Reply) != "remote" || !bytes.Equal(got.ActivationSha256, bytes.Repeat([]byte{0xef}, 32)) {
		t.Fatal("response aliases reader or request")
	}
	if got, err := c.QueryPublic(ctx, publicRequest("next")); got != nil || err != duplicateInvocation || remoteCalls != 1 || localCalls != 1 {
		t.Fatal("terminal replay", err)
	}
}

func TestPublicReadRejectsBeforeOutbound(t *testing.T) {
	c, ctx := readControl(t, publicReadFunc(func(context.Context, string, string, []byte, [32]byte) ([]byte, error) {
		t.Error("invalid input reached reader")
		return nil, nil
	}))
	r := publicRequest("bad")
	for _, role := range []string{"", "desktop", "lifecycle"} {
		if got, err := c.QueryPublic(context.WithValue(ctx, roleKey{}, role), r); got != nil || err != denied {
			t.Fatal("wrong role", err)
		}
	}
	if _, err := c.QueryPublic(context.WithValue(ctx, callerKey{}, ""), r); err != denied {
		t.Fatal("missing caller")
	}
	if _, err := c.QueryPublic(ctx, nil); err != invalid {
		t.Fatal("nil request")
	}
	r.Generation--
	if _, err := c.QueryPublic(ctx, r); err != unavailable {
		t.Fatal("stale generation")
	}
	for i, mutate := range []func(*v1.QueryPublicRequest){
		func(r *v1.QueryPublicRequest) { r.Header = nil },
		func(r *v1.QueryPublicRequest) { r.Header.RequestId = "bad id" },
		func(r *v1.QueryPublicRequest) { r.Generation = 0 },
		func(r *v1.QueryPublicRequest) { r.ProtoReflect().SetUnknown([]byte{120, 1}) },
		func(r *v1.QueryPublicRequest) { r.Uri, _, _ = strings.Cut(r.Uri, "@") },
		func(r *v1.QueryPublicRequest) { r.Uri = strings.ToUpper(r.Uri) },
		func(r *v1.QueryPublicRequest) { r.Uri += "?next" },
		func(r *v1.QueryPublicRequest) { r.Uri = strings.Replace(r.Uri, "paper-index", "control", 1) },
		func(r *v1.QueryPublicRequest) {
			r.Uri = strings.Replace(r.Uri, strings.Repeat("cd", 32), strings.Repeat("00", 32), 1)
		},
		func(r *v1.QueryPublicRequest) { r.Route = 0 },
		func(r *v1.QueryPublicRequest) { r.Route = 99 },
		func(r *v1.QueryPublicRequest) { r.Payload = []byte("../p002") },
		func(r *v1.QueryPublicRequest) { r.Route = v1.InvokeRequest_ROUTE_SEARCH; r.Payload = []byte{0xff} },
		func(r *v1.QueryPublicRequest) {
			r.Route = v1.InvokeRequest_ROUTE_SEARCH
			r.Payload = make([]byte, paper.MaxInput+1)
		},
		func(r *v1.QueryPublicRequest) { r.ActivationSha256 = nil },
		func(r *v1.QueryPublicRequest) { r.ActivationSha256 = r.ActivationSha256[:31] },
		func(r *v1.QueryPublicRequest) { r.ActivationSha256 = append(r.ActivationSha256, 1) },
		func(r *v1.QueryPublicRequest) { clear(r.ActivationSha256) },
		func(r *v1.QueryPublicRequest) { r.ActivationSha256 = bytes.Repeat([]byte{0xcd}, 32) },
	} {
		r := publicRequest("bad")
		mutate(r)
		if got, err := c.QueryPublic(ctx, r); got != nil || err != invalid {
			t.Fatal("accepted invalid request", i, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.QueryPublic(canceled, publicRequest("bad")); err != context.Canceled || len(c.invocations.entries) != 0 {
		t.Fatal("consumed invalid request IDs", err)
	}
	if err := c.drain(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.QueryPublic(ctx, publicRequest("drained")); err != full {
		t.Fatal("drain allowed outbound read", err)
	}
}

func TestPublicReadReplyValidation(t *testing.T) {
	const search, document = v1.InvokeRequest_ROUTE_SEARCH, v1.InvokeRequest_ROUTE_DOCUMENT
	for i, tc := range []struct {
		route v1.InvokeRequest_Route
		reply []byte
		err   error
		code  codes.Code
	}{
		{search, []byte{}, nil, codes.OK},
		{search, []byte("p002\np003"), nil, codes.OK},
		{search, nil, nil, codes.FailedPrecondition},
		{search, []byte("p002\np001"), nil, codes.FailedPrecondition},
		{search, []byte("p002\np002"), nil, codes.FailedPrecondition},
		{search, nil, paper.ErrMissing, codes.FailedPrecondition},
		{document, nil, paper.ErrMissing, codes.NotFound},
		{document, []byte("private"), paper.ErrMissing, codes.FailedPrecondition},
		{document, nil, errors.Join(paper.ErrMissing, errors.New("private")), codes.FailedPrecondition},
		{document, []byte{}, nil, codes.FailedPrecondition},
		{document, []byte{0xff}, nil, codes.FailedPrecondition},
		{document, []byte("control\n"), nil, codes.FailedPrecondition},
		{document, bytes.Repeat([]byte("d"), paper.MaxReply+1), nil, codes.FailedPrecondition},
		{document, bytes.Repeat([]byte("d"), paper.MaxReply), nil, codes.OK},
		{document, nil, paper.ErrBusy, codes.ResourceExhausted},
		{document, nil, paper.ErrInput, codes.InvalidArgument},
		{document, nil, fmt.Errorf("private: %w", context.Canceled), codes.Canceled},
		{document, nil, fmt.Errorf("private: %w", context.DeadlineExceeded), codes.DeadlineExceeded},
		{document, nil, status.Error(codes.Internal, "private"), codes.FailedPrecondition},
	} {
		r := publicRequest("query")
		r.Route = tc.route
		if tc.route == v1.InvokeRequest_ROUTE_SEARCH {
			r.Payload = bytes.Repeat([]byte("x"), paper.MaxInput)
		}
		c, ctx := readControl(t, publicReadFunc(func(_ context.Context, _ string, route string, input []byte, _ [32]byte) ([]byte, error) {
			if route != invocationRoute(r.Route) || !bytes.Equal(input, r.Payload) {
				t.Fatal("changed route or input")
			}
			return tc.reply, tc.err
		}))
		got, err := c.QueryPublic(ctx, r)
		if status.Code(err) != tc.code || err != nil && (got != nil || strings.Contains(err.Error(), "private")) ||
			err == nil && (got == nil || got.Reply == nil || !bytes.Equal(got.Reply, tc.reply)) {
			t.Fatal("invalid reply handling", i, status.Code(err))
		}
		if _, err := c.QueryPublic(ctx, r); err != duplicateInvocation {
			t.Fatal("reused operation after completion", i)
		}
	}
}

func TestPublicReadCancellation(t *testing.T) {
	for _, mode := range []string{"cancel", "shutdown", "caller"} {
		t.Run(mode, func(t *testing.T) {
			entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			c, ctx := readControl(t, publicReadFunc(func(job context.Context, _ string, _ string, _ []byte, _ [32]byte) ([]byte, error) {
				close(entered)
				<-job.Done()
				close(canceled)
				select {
				case <-release:
				case <-time.After(2 * time.Second):
				}
				// Even a successful late reply must be suppressed.
				return []byte("late"), nil
			}))
			ctx, stop := context.WithTimeout(ctx, 4*time.Second)
			defer stop()
			r := publicRequest("query")
			result := make(chan error, 1)
			go func() {
				got, err := c.QueryPublic(ctx, r)
				if got != nil {
					err = errors.New("data after cancellation")
				}
				result <- err
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("reader not reached")
			}
			if _, err := c.QueryPublic(ctx, publicRequest("query")); err != duplicateInvocation {
				t.Fatal("concurrent duplicate")
			}
			ack := make(chan error, 1)
			switch mode {
			case "cancel":
				cancel := &v1.CancelInvocationRequest{Header: publicRequest("cancel").Header, Generation: r.Generation, InvocationId: "query"}
				if _, err := c.CancelInvocation(context.WithValue(ctx, callerKey{}, "cli-b"), cancel); err != missingInvocation {
					t.Fatal("wrong owner", err)
				}
				cancel.Generation--
				if _, err := c.CancelInvocation(ctx, cancel); err != unavailable {
					t.Fatal("stale cancel", err)
				}
				cancel.Generation++
				go func() {
					got, err := c.CancelInvocation(ctx, cancel)
					if err == nil && got.GetRequestId() != "cancel" {
						err = errors.New("wrong acknowledgment")
					}
					ack <- err
				}()
			case "shutdown":
				if _, err := c.Stop(ctx, &v1.StopRequest{Header: publicRequest("stop").Header}); err != nil {
					t.Fatal("CLI force stop", err)
				}
			case "caller":
				stop()
			}
			select {
			case <-canceled:
			case <-time.After(2 * time.Second):
				t.Fatal("reader did not observe cancellation")
			}
			if s, _ := c.snapshot(); s.ActiveJobs != 1 {
				t.Fatal("idle during reader cleanup")
			}
			select {
			case <-ack:
				t.Fatal("acknowledged cancel before reader exit")
			default:
			}
			close(release)
			select {
			case err := <-result:
				if status.Code(err) != codes.Canceled && !errors.Is(err, context.Canceled) {
					t.Fatal("terminal error", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("missing terminal result")
			}
			if mode == "cancel" {
				select {
				case err := <-ack:
					if err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal("missing cancel acknowledgment")
				}
				for _, id := range []string{"cancel", "query"} {
					if _, err := c.QueryPublic(ctx, publicRequest(id)); err != duplicateInvocation {
						t.Fatal("replayed cancellation namespace")
					}
				}
			}
			if s, _ := c.snapshot(); s.ActiveJobs != 0 || c.invocations.active != 0 {
				t.Fatal("invocation left active")
			}
		})
	}
}

func TestPublicReadLifecycleStop(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	c, ctx := readControl(t, publicReadFunc(func(job context.Context, _ string, _ string, _ []byte, _ [32]byte) ([]byte, error) {
		close(entered)
		select {
		case <-job.Done():
			return nil, job.Err()
		case <-release:
			return []byte("public"), nil
		}
	}))
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	lifecycle := context.WithValue(ctx, roleKey{}, "lifecycle")
	stop := &v1.StopRequest{Header: publicRequest("stop").Header}
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 2, MemoryBytes: 2 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := capacity.Update(scheduler.Sample{ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true,
		PressureKnown: true, FreeDiskBytes: 1 << 30, FreeMemoryBytes: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	local, err := capacity.Reserve(ctx, scheduler.Job{ID: "local", MemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer local.Release()
	lease, err := capacity.ReserveBatch(ctx, []scheduler.Job{{ID: "lease", MemoryBytes: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	c.cfg.Capacity = capacity
	initial, changed := c.snapshot()
	done := make(chan error, 1)
	go func() {
		got, err := c.QueryPublic(ctx, publicRequest("read"))
		if err == nil && string(got.GetReply()) != "public" {
			err = errors.New("lost admitted reply")
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("reader did not start")
	}
	select {
	case <-changed:
	default:
		t.Fatal("admission did not notify watchers")
	}
	if s, _ := c.snapshot(); s.ActiveJobs != 3 || s.Cursor <= initial.Cursor || s.State != v1.Status_STATE_READY {
		t.Fatal("incorrect combined local and public count")
	}
	if a, _ := c.activitySnapshot(); a.Status.ActiveJobs != 3 || a.ReservedSlots != 1 {
		t.Fatal("public read or working job counted as a reserved slot")
	}
	if _, err := c.Drain(lifecycle, &v1.DrainRequest{Header: publicRequest("drain").Header}); err != nil {
		t.Fatal(err)
	}
	local.Release()
	lease.Release()
	held, changed := c.snapshot()
	if held.ActiveJobs != 1 || held.State != v1.Status_STATE_DRAINING || capacity.Stats().ActiveJobs != 0 {
		t.Fatal("drain hid active public read")
	}
	if _, err := c.QueryPublic(ctx, publicRequest("new")); err != full {
		t.Fatal("admitted a read after drain", err)
	}
	if _, err := c.Stop(lifecycle, stop); err != unavailable {
		t.Fatal("lifecycle stop interrupted a read", err)
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("blocked public read failed to finish")
	}
	select {
	case <-changed:
	default:
		t.Fatal("completion did not notify watchers")
	}
	if s, _ := c.snapshot(); s.ActiveJobs != 0 || s.Cursor <= held.Cursor || s.State != v1.Status_STATE_DRAINING {
		t.Fatal("read completion left lifecycle busy")
	}
	if _, err := c.Stop(lifecycle, stop); err != nil {
		t.Fatal("could not stop once idle", err)
	}
}
