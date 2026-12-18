package api

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func activityControl(t *testing.T) (*control, authCase) {
	t.Helper()
	f := authSetup(t)
	s, err := scheduler.New(settings.Limits{MaxJobs: 4, MemoryBytes: 4 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(scheduler.Sample{ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true,
		PressureKnown: true, FreeMemoryBytes: 1 << 30, FreeDiskBytes: 1 << 30}); err != nil {
		t.Fatal(err)
	}
	return &control{cfg: Config{Capacity: s}, auth: f.server, cursor: 1, changed: make(chan struct{}),
		watches: make(chan struct{}, 1), commits: make(chan struct{}, 1), halt: make(chan struct{})}, f
}

func TestActivitySharesStatusAndStopBoundary(t *testing.T) {
	c, f := activityControl(t)
	ctx := context.WithValue(f.ctx, roleKey{}, "cli")
	read := func(total, slots uint32) *v1.Status {
		t.Helper()
		s, err := c.GetStatus(ctx, &v1.StatusRequest{Header: f.header()})
		if err != nil {
			t.Fatal(err)
		}
		a, err := c.GetActivity(ctx, &v1.StatusRequest{Header: f.header()})
		if err != nil || !proto.Equal(s, a.GetStatus()) || s.Capabilities != 511 ||
			s.ActiveJobs != total || a.ReservedSlots != slots {
			t.Fatalf("status %v, activity %v, error %v", s, a, err)
		}
		return s
	}
	idle := read(0, 0)
	b, err := c.cfg.Capacity.ReserveBatch(ctx, []scheduler.Job{{ID: "a", MemoryBytes: 1}, {ID: "b", MemoryBytes: 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Release()
	busy := read(2, 2)
	if busy.Cursor <= idle.Cursor || read(2, 2).Cursor != busy.Cursor {
		t.Fatal("unstable cursor")
	}
	lifecycle := context.WithValue(ctx, roleKey{}, "lifecycle")
	if err := c.drain(lifecycle); err != nil {
		t.Fatal(err)
	}
	if got := read(2, 2); got.State != v1.Status_STATE_DRAINING || got.Cursor <= busy.Cursor {
		t.Fatal("lost reservation during drain")
	}
	req := &v1.StopRequest{Header: f.header()}
	if _, err := c.Stop(lifecycle, req); err != unavailable {
		t.Fatal("lifecycle stop ignored reserved slots", err)
	}
	b.Release()
	read(0, 0)
	if _, err := c.Stop(lifecycle, req); err != nil {
		t.Fatal(err)
	}
}

func TestActivitySamplingOrder(t *testing.T) {
	c, _ := activityControl(t)
	var observed atomic.Uint32
	// Each read sees a unique monotone value. A slow reader must not
	// overwrite a newer observation in the shared cursor sequence.
	c.cfg.Peers = func() uint32 {
		n := observed.Add(1)
		if n%2 == 1 {
			runtime.Gosched()
		}
		return n
	}
	const requests = 64
	start := make(chan struct{})
	results := make(chan *v1.Status, requests)
	for range requests {
		go func() {
			<-start
			s, _ := c.snapshot()
			results <- s
		}()
	}
	close(start)
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	for range requests {
		select {
		case s := <-results:
			if s.Cursor != 1+uint64(s.ConnectedPeers) {
				t.Fatal("snapshot order", s.Cursor, s.ConnectedPeers)
			}
		case <-timeout.C:
			t.Fatal("concurrent snapshot stalled")
		}
	}
}

type watchSink[T any] struct {
	grpc.ServerStreamingServer[T]
	ctx  context.Context
	send func(*T) error
}

func (s watchSink[T]) Context() context.Context { return s.ctx }
func (s watchSink[T]) Send(m *T) error          { return s.send(m) }

func TestActivityReservationOnlyChangeWakesBothWatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, f := activityControl(t)
		c.watches = make(chan struct{}, 2)
		ctx, cancel := context.WithCancel(f.ctx)
		defer cancel()
		job := scheduler.Job{ID: "worker", MemoryBytes: 1}
		r, err := c.cfg.Capacity.Reserve(ctx, job)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Release()
		old, _ := c.snapshot()
		request := func(method string) *v1.WatchRequest {
			req := &v1.WatchRequest{Header: f.header(), Generation: old.Generation, AfterCursor: old.Cursor}
			f.sign(t, "desktop", method, req)
			return req
		}
		legacy := request(v1.Control_Watch_FullMethodName)
		current := request(v1.Control_WatchActivity_FullMethodName)
		var s *v1.Status
		var a *v1.Activity
		done := make(chan error, 2)
		go func() {
			done <- c.Watch(legacy, watchSink[v1.Status]{ctx: ctx, send: func(m *v1.Status) error {
				s = m
				return nil
			}})
		}()
		go func() {
			done <- c.WatchActivity(current, watchSink[v1.Activity]{ctx: ctx, send: func(m *v1.Activity) error {
				a = m
				return nil
			}})
		}()
		synctest.Wait()
		if s != nil || a != nil || len(c.watches) != 2 {
			t.Fatal("unexpected refresh for matching cursor")
		}
		if err := c.WatchActivity(request(v1.Control_WatchActivity_FullMethodName), watchSink[v1.Activity]{ctx: ctx}); status.Code(err) != codes.ResourceExhausted {
			t.Fatal("separate stream capacity", err)
		}
		r.Release()
		batch, err := c.cfg.Capacity.ReserveBatch(ctx, []scheduler.Job{job})
		if err != nil {
			t.Fatal(err)
		}
		defer batch.Release()
		time.Sleep(time.Second) // Let the shared polling path observe the change.
		synctest.Wait()
		if s == nil || !proto.Equal(s, a.GetStatus()) || s.Cursor != old.Cursor+1 || s.Capabilities != 15 ||
			s.ActiveJobs != 1 || a.ReservedSlots != 1 {
			t.Fatalf("missing reservation-only event, status %v, activity %v", s, a)
		}
		cancel()
		for range 2 {
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		}
		if len(c.watches) != 0 {
			t.Fatal("stream retained after cancellation")
		}
	})
}

func TestActivityExactMethodAndCursor(t *testing.T) {
	c, f := activityControl(t)
	for _, methods := range [][2]string{
		{v1.Control_GetStatus_FullMethodName, v1.Control_GetActivity_FullMethodName},
		{v1.Control_GetActivity_FullMethodName, v1.Control_GetStatus_FullMethodName},
	} {
		req := &v1.StatusRequest{Header: f.header()}
		f.sign(t, "cli", methods[0], req)
		if _, err := f.server.authorize(f.ctx, methods[1], req); err != denied {
			t.Fatal("substituted status method", err)
		}
	}
	req := &v1.WatchRequest{Header: f.header()}
	f.sign(t, "cli", v1.Control_Watch_FullMethodName, req)
	if err := c.WatchActivity(req, watchSink[v1.Activity]{ctx: f.ctx}); err != denied {
		t.Fatal("accepted legacy watch proof", err)
	}
	f.sign(t, "cli", v1.Control_WatchActivity_FullMethodName, req)
	if err := c.Watch(req, watchSink[v1.Status]{ctx: f.ctx}); err != denied {
		t.Fatal("accepted activity watch proof", err)
	}
	req.AfterCursor = 10
	f.sign(t, "cli", v1.Control_WatchActivity_FullMethodName, req)
	if err := c.WatchActivity(req, watchSink[v1.Activity]{ctx: f.ctx}); status.Code(err) != codes.InvalidArgument {
		t.Fatal("accepted cursor without generation", err)
	}
	for _, generation := range []uint64{f.server.generation, f.server.generation - 1} {
		req.Generation = generation
		f.sign(t, "cli", v1.Control_WatchActivity_FullMethodName, req)
		end := errors.New("stop after refresh")
		err := c.WatchActivity(req, watchSink[v1.Activity]{ctx: f.ctx, send: func(a *v1.Activity) error {
			if a.Status.Generation != f.server.generation || a.Status.Cursor != 1 || a.ReservedSlots != 0 {
				t.Fatal("incomplete refresh", a)
			}
			return end
		}})
		if err != end || len(c.watches) != 0 {
			t.Fatal("missing refresh or retained stream", err)
		}
	}
}

type watchProofSink struct {
	grpc.ClientStream
	request *v1.WatchRequest
}

func (s *watchProofSink) SendMsg(msg any) error {
	s.request = msg.(*v1.WatchRequest)
	return nil
}

func TestClientSignsExactWatchMethod(t *testing.T) {
	f := authSetup(t)
	f.server.now = time.Now
	ep := privateEndpoint(t)
	key, err := ep.key("desktop", true)
	if err != nil {
		t.Fatal(err)
	}
	f.server.keys["desktop"] = key
	c := Client{ep: ep, role: "desktop", ControlClient: challengeTransport{
		reply: func(req *v1.ChallengeRequest) *v1.ChallengeResponse {
			reply, err := f.server.challenge(f.ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			return reply
		},
	}}
	for _, method := range []string{v1.Control_Watch_FullMethodName, v1.Control_WatchActivity_FullMethodName} {
		sink := &watchProofSink{}
		start := func(_ context.Context, _ *grpc.StreamDesc, _ *grpc.ClientConn, got string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
			if got != method {
				t.Fatal("wrong stream target", got)
			}
			return sink, nil
		}
		stream, err := c.stream(f.ctx, nil, nil, method, start)
		if err != nil {
			t.Fatal(err)
		}
		req := &v1.WatchRequest{Header: c.Header("watch")}
		if err := stream.SendMsg(req); err != nil || sink.request == nil || req.Header.Proof != nil || req.Header.Nonce != nil {
			t.Fatal("missing proof or modified input", err)
		}
		if _, err := f.server.authorize(f.ctx, method, sink.request); err != nil {
			t.Fatal("wrong stream proof", method, err)
		}
	}
	if _, err := c.stream(f.ctx, nil, nil, v1.Control_WatchActivity_FullMethodName+"Other", nil); err == nil {
		t.Fatal("unexpected stream extension")
	}
}
