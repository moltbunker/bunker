package api

import (
	"context"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/testkit"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type availabilityFunc func(context.Context) (routing.Availability, error)

func (f availabilityFunc) Availability(ctx context.Context) (routing.Availability, error) {
	return f(ctx)
}

func roleSnapshot(standby bool) routing.Availability {
	a := routing.Availability{
		Release: [32]byte{1}, Activation: [32]byte{2}, ObservedMS: 3500, EstimateMS: 3499,
		IssuedMS: 1000, HandoverMS: 3000, ExpiresMS: 5000, ClockErrorMS: 40,
		Window: routing.WindowEligible, Eligible: 14,
	}
	if standby {
		a.Standby = &routing.StandbyStatus{Stage: routing.StandbyPublished, VerifiedMS: 3100, Sources: 6}
	} else {
		a.Reader = &routing.ReaderStatus{Seeds: 12, Last: &routing.ReadObservation{
			CompletedMS: 3400, Lookups: 8, Queries: 8, Directory: 4, Responder: 4, Outcome: routing.ReadAnswered,
		}}
	}
	return a
}

func TestAvailabilityAuth(t *testing.T) {
	f := authSetup(t)
	const method = v1.Control_GetAvailability_FullMethodName
	makeRequest := func() *v1.AvailabilityRequest {
		return &v1.AvailabilityRequest{Header: f.header(), Generation: f.server.generation}
	}
	for _, change := range []func(*v1.AvailabilityRequest){
		func(q *v1.AvailabilityRequest) { q.Standby = true },
		func(q *v1.AvailabilityRequest) { q.Generation++ },
		func(q *v1.AvailabilityRequest) { q.Header.RequestId += "x" },
	} {
		r := makeRequest()
		f.sign(t, "cli", method, r)
		change(r)
		if _, err := f.server.authorize(f.ctx, method, r); err != denied {
			t.Fatal("unsigned scope change", err)
		}
	}
	r := makeRequest()
	f.sign(t, "cli", method, r)
	if _, err := f.server.authorize(f.ctx, method, r); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.authorize(f.ctx, method, r); err != denied {
		t.Fatal("replay", err)
	}
	r = makeRequest()
	f.sign(t, "cli", v1.Control_GetStatus_FullMethodName, r)
	if _, err := f.server.authorize(f.ctx, method, r); err != denied {
		t.Fatal("different method authorized", err)
	}
	if capabilities("cli") != 511 || required(method) != 0 {
		t.Fatal("legacy scope changed")
	}
}

func TestAvailabilityRoleAndDrain(t *testing.T) {
	f := authSetup(t)
	ctx := context.WithValue(context.WithValue(f.ctx, roleKey{}, "cli"), callerKey{}, "author")
	c := &control{auth: f.server, halt: make(chan struct{})}
	q := &v1.AvailabilityRequest{Header: f.header(), Generation: f.server.generation}
	if got, err := c.GetAvailability(ctx, q); err != unavailable || got != nil {
		t.Fatal("role not enrolled", err)
	}
	calls := 0
	get := func(d bool) AvailabilitySource {
		return availabilityFunc(func(ctx context.Context) (routing.Availability, error) {
			calls++
			return roleSnapshot(d), nil
		})
	}
	c.cfg.ReaderAvailability = get(false)
	c.cfg.StandbyAvailability = get(true)
	for _, role := range []string{"desktop", "lifecycle", ""} {
		if got, err := c.GetAvailability(context.WithValue(ctx, roleKey{}, role), q); err != denied || got != nil {
			t.Fatal("wrong role", err)
		}
	}
	q.Generation++
	if got, err := c.GetAvailability(ctx, q); err != unavailable || got != nil {
		t.Fatal("wrong generation", err)
	}
	q.Generation--
	q.Header.Profile = "other"
	if got, err := c.GetAvailability(ctx, q); err != invalid || got != nil {
		t.Fatal("wrong profile", err)
	}
	q.Header = f.header()
	if calls != 0 {
		t.Fatal("unauthorized callback")
	}
	for _, q.Standby = range []bool{false, true} {
		out, err := c.GetAvailability(ctx, q)
		if err != nil || rpc.CheckAvailability(q, out) != nil || (out.Standby != nil) != q.Standby {
			t.Fatal("wrong scope", err)
		}
	}
	if calls != 2 {
		t.Fatal("unexpected observation count")
	}
	c.cfg.StandbyAvailability = get(false)
	if out, err := c.GetAvailability(ctx, q); out != nil || err != unavailable {
		t.Fatal("wrong snapshot escaped")
	}
	c.cfg.StandbyAvailability = availabilityFunc(func(context.Context) (routing.Availability, error) {
		return roleSnapshot(true), errors.New("private local detail")
	})
	if out, err := c.GetAvailability(ctx, q); out != nil || err != unavailable {
		t.Fatal("error not sanitized")
	}
	for _, reason := range []string{"drain", "cancel", "halt"} {
		t.Run(reason, func(t *testing.T) {
			call, cancel := context.WithCancel(ctx)
			defer cancel()
			service := &control{auth: f.server, halt: make(chan struct{})}
			entered, done := make(chan struct{}), make(chan struct{})
			service.cfg.StandbyAvailability = availabilityFunc(func(context.Context) (routing.Availability, error) {
				close(entered)
				<-done
				return roleSnapshot(true), nil
			})
			result := make(chan error, 1)
			go func() {
				out, err := service.GetAvailability(call, q)
				if out != nil {
					err = errors.New("stale snapshot delivered")
				}
				result <- err
			}()
			<-entered
			want := codes.FailedPrecondition
			switch reason {
			case "drain":
				service.mu.Lock()
				service.draining = true
				service.mu.Unlock()
			case "cancel":
				cancel()
				want = codes.Canceled
			case "halt":
				close(service.halt)
			}
			close(done)
			if err := <-result; status.Code(err) != want {
				t.Fatal("callback survived", reason, err)
			}
		})
	}
}

func TestDesktopAvailabilityScope(t *testing.T) {
	const method = v1.Control_GetAvailability_FullMethodName
	f := authSetup(t)
	f.clock = testkit.NewClock(time.Now())
	f.server.now = f.clock.Now
	c := &control{auth: f.server, halt: make(chan struct{})}
	calls := 0
	for _, standby := range []bool{false, true} {
		source := availabilityFunc(func(ctx context.Context) (routing.Availability, error) {
			if ctx.Value(roleKey{}) != "desktop" || ctx.Value(callerKey{}) != credentialCaller("desktop", f.server.keys["desktop"]) {
				t.Fatal("desktop role changed")
			}
			calls++
			return roleSnapshot(standby), nil
		})
		c.cfg = Config{ReaderAvailability: source}
		if standby {
			c.cfg = Config{StandbyAvailability: source}
		}
		q := &v1.AvailabilityRequest{Header: f.header(), Generation: f.server.generation, Standby: standby}
		read := func(want codes.Code) {
			t.Helper()
			out, err := c.unary(f.ctx, q, &grpc.UnaryServerInfo{FullMethod: method}, func(ctx context.Context, req any) (any, error) {
				return c.GetAvailability(ctx, req.(*v1.AvailabilityRequest))
			})
			if status.Code(err) != want || want == codes.OK && rpc.CheckAvailability(q, out.(*v1.Availability)) != nil {
				t.Fatalf("standby=%t wanted %v, got %v", standby, want, err)
			}
		}
		c.auth.desktopAvailability = false
		f.sign(t, "desktop", method, q)
		read(codes.PermissionDenied)
		c.auth.desktopAvailability = true
		read(codes.Unauthenticated)
		f.sign(t, "desktop", method, q)
		q.Standby = !standby
		read(codes.Unauthenticated)
		f.sign(t, "desktop", method, q)
		read(codes.FailedPrecondition)
		q.Standby = standby
		q.Generation++
		f.sign(t, "desktop", method, q)
		read(codes.FailedPrecondition)
		q.Generation--
		q.Header.Profile = "other"
		f.sign(t, "desktop", method, q)
		read(codes.Unauthenticated)
		q.Header = f.header()
		f.sign(t, "desktop", method, q)
		read(codes.OK)
		read(codes.Unauthenticated)
	}
	if calls != 2 {
		t.Fatal("unauthorized observation", calls)
	}
	query := publicRequest("query")
	query.Header, query.Generation = f.header(), f.server.generation
	f.sign(t, "desktop", v1.Control_QueryPublic_FullMethodName, query)
	if _, err := f.server.authorize(f.ctx, v1.Control_QueryPublic_FullMethodName, query); status.Code(err) != codes.PermissionDenied {
		t.Fatal("desktop could contact peers", err)
	}
}

func TestAvailabilityClientBinding(t *testing.T) {
	const method = v1.Control_GetAvailability_FullMethodName
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		c, f := snapshotClient(t, role)
		f.server.desktopAvailability = true
		for _, mode := range []string{"ok", "stale", "wrong-scope", "wrong-response"} {
			q := &v1.AvailabilityRequest{Header: f.header(), Generation: f.server.generation}
			if mode == "stale" {
				q.Generation--
			}
			out := new(v1.Availability)
			called := false
			invoke := func(ctx context.Context, path string, raw, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
				called = true
				signed := raw.(*v1.AvailabilityRequest)
				if _, err := f.server.authorize(ctx, path, signed); err != nil {
					return err
				}
				proto.Merge(out, availabilityResult(signed, roleSnapshot(mode == "wrong-scope")))
				if mode == "wrong-response" {
					out.RequestId = "another"
				}
				return nil
			}
			err := c.unary(f.ctx, method, q, out, nil, invoke)
			if called != (role != "lifecycle" && mode != "stale") {
				t.Fatal("unexpected dispatch", role, mode, err)
			}
			if role != "lifecycle" && mode == "ok" {
				if err != nil || out.Reader == nil {
					t.Fatal("refused authentic observation", err)
				}
			} else if err == nil || proto.Size(out) != 0 {
				t.Fatal("wrong role or request escaped", role, mode)
			}
		}
	}
}
