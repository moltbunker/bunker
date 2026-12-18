package api

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func launchRequests() (*v1.PrepareLaunchRequest, *v1.CommitLaunchRequest) {
	r := reservationRequest()
	p := &v1.PrepareLaunchRequest{Header: r.Header, Generation: r.Generation,
		DeploymentId: r.DeploymentId, SelectionSha256: r.SelectionSha256}
	q := &v1.CommitLaunchRequest{Header: proto.Clone(r.Header).(*v1.Header), Generation: r.Generation,
		DeploymentId: r.DeploymentId, SelectionSha256: bytes.Clone(r.SelectionSha256),
		ActivationSha256: bytes.Repeat([]byte{9}, 32), ActivationApproval: []byte("unverified")}
	return p, q
}

func TestLaunchProofAndDeadline(t *testing.T) {
	f := authSetup(t)
	for _, method := range []string{v1.Control_PrepareLaunch_FullMethodName, v1.Control_CommitLaunch_FullMethodName} {
		if unaryTimeout(method, time.Second) != 15*time.Second || required(method) != 0 ||
			unaryTimeout(method+"/other", time.Second) != time.Second {
			t.Fatal("incorrect method scope or timeout")
		}
		for _, change := range []string{"method", "selection", "deployment", "generation", "activation", "approval", "standby"} {
			p, q := launchRequests()
			p.Header, p.Generation = f.header(), f.server.generation
			q.Header, q.Generation = f.header(), f.server.generation
			var req rpc.ControlRequest = q
			if method == v1.Control_PrepareLaunch_FullMethodName {
				if change == "approval" || change == "activation" {
					continue
				}
				req = p
			}
			signedMethod := method
			if change == "method" {
				signedMethod = v1.Control_ReservePlacement_FullMethodName
			}
			f.sign(t, "cli", signedMethod, req)
			switch change {
			case "standby":
				p.Standby, q.Standby = true, true
			case "generation":
				p.Generation++
				q.Generation++
			case "selection":
				p.SelectionSha256[0]++
				q.SelectionSha256[0]++
			case "deployment":
				p.DeploymentId = "dep-" + strings.Repeat("b", 32)
				q.DeploymentId = p.DeploymentId
			case "activation":
				q.ActivationSha256[0]++
			case "approval":
				q.ActivationApproval[0]++
			}
			if _, err := f.server.authorize(f.ctx, method, req); err != denied {
				t.Fatalf("changed %s authorized", change)
			}
		}
	}
}

// Use signed challenges and a substituted transport. Even a well-formed packet
// or confirmation must be withheld if its evidence or bindings are invalid.
func TestLaunchClientGate(t *testing.T) {
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		client, f := snapshotClient(t, role)
		p, q := launchRequests()
		p.Header, q.Header = f.header(), f.header()
		for _, tc := range []struct {
			path  string
			req   rpc.ControlRequest
			reply proto.Message
			boot  *uint64
		}{
			{v1.Control_PrepareLaunch_FullMethodName, p, &v1.PrepareLaunchResponse{}, &p.Generation},
			{v1.Control_CommitLaunch_FullMethodName, q, &v1.CommitLaunchResponse{}, &q.Generation},
		} {
			calls := 0
			invoke := func(ctx context.Context, path string, req, reply any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
				calls++
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > challengeTTL {
					t.Fatal("missing deadline")
				}
				if _, err := f.server.authorize(ctx, path, req.(rpc.ControlRequest)); err != nil {
					t.Fatal(err)
				}
				switch r := reply.(type) {
				case *v1.PrepareLaunchResponse:
					r.RequestId, r.DeploymentId, r.Generation = p.Header.RequestId, p.DeploymentId, p.Generation
					r.SelectionSha256, r.ActivationSha256, r.Packet = p.SelectionSha256, q.ActivationSha256, []byte("unverified")
				case *v1.CommitLaunchResponse:
					r.RequestId, r.DeploymentId, r.Generation = q.Header.RequestId, q.DeploymentId, q.Generation
					r.SelectionSha256, r.ActivationSha256, r.ApprovalSha256 = q.SelectionSha256, q.ActivationSha256, bytes.Repeat([]byte{3}, 32)
				}
				return nil
			}
			run := func() error { return client.unary(f.ctx, tc.path, tc.req, tc.reply, nil, invoke) }
			if role != "cli" {
				if status.Code(run()) != codes.PermissionDenied || calls != 0 {
					t.Fatal("non-CLI launched")
				}
				continue
			}
			*tc.boot--
			if err := run(); err != unavailable || calls != 0 {
				t.Fatal("stale boot reached transport", err)
			}
			*tc.boot++
			if err := run(); err != denied || calls != 1 || proto.Size(tc.reply) != 0 {
				t.Fatal("accepted unbound response", err)
			}
		}
	}
}

func TestLaunchClosed(t *testing.T) {
	c, ctx := readControl(t, nil)
	c.auth.now = time.Now
	p, q := launchRequests()
	check := func(ctx context.Context, want error) {
		t.Helper()
		if r, err := c.PrepareLaunch(ctx, p); r != nil || err != want {
			t.Fatal("unexpected prepare result", err)
		}
		if r, err := c.CommitLaunch(ctx, q); r != nil || err != want {
			t.Fatal("unexpected commit result", err)
		}
	}
	check(ctx, unavailable)
	var calls int
	c.cfg.PrepareLaunch = func(context.Context, string, string, [32]byte) ([32]byte, []byte, error) {
		calls++
		if calls == 1 {
			return [32]byte{}, nil, errors.New("private reason")
		}
		return [32]byte{1}, []byte("bad packet"), nil
	}
	c.cfg.CommitLaunch = func(context.Context, string, string, [32]byte, [32]byte, []byte) error {
		t.Fatal("bad approval reached requester")
		return nil
	}
	check(context.WithValue(ctx, roleKey{}, "desktop"), denied)
	p.Generation--
	q.Generation--
	check(ctx, unavailable)
	p.Generation++
	q.Generation++
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	check(canceled, context.Canceled)
	for i := 1; i <= 2; i++ {
		if r, err := c.PrepareLaunch(ctx, p); r != nil || err != unavailable || calls != i {
			t.Fatal("exposed invalid packet or private reason")
		}
		if r, err := c.CommitLaunch(ctx, q); r != nil || err != invalid {
			t.Fatal("accepted invalid approval")
		}
	}
}

func TestLaunchSerializesWithReservations(t *testing.T) {
	for _, action := range []string{"drain", "caller", "deadline"} {
		t.Run(action, func(t *testing.T) {
			c, ctx := readControl(t, nil)
			ctx, stop := context.WithTimeout(ctx, 3*time.Second)
			defer stop()
			p, q := launchRequests()
			started := make(chan struct{})
			c.cfg.PrepareLaunch = func(ctx context.Context, caller, deployment string, selection [32]byte) ([32]byte, []byte, error) {
				if caller != "cli-a" || deployment != p.DeploymentId || selection != [32]byte(p.SelectionSha256) {
					t.Error("wrong request binding")
				}
				close(started)
				<-ctx.Done()
				return [32]byte{1}, []byte("partial"), nil
			}
			c.cfg.CommitLaunch = func(context.Context, string, string, [32]byte, [32]byte, []byte) error {
				t.Fatal("concurrent commit")
				return nil
			}
			c.cfg.ReservePlacement = func(context.Context, string, string, [32]byte) ([3][32]byte, error) {
				return [3][32]byte{{1}, {2}, {3}}, nil
			}
			timeout := 2 * time.Second
			if action == "deadline" {
				timeout = 200 * time.Millisecond
			}
			active, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				r, err := c.PrepareLaunch(active, p)
				if r != nil {
					t.Error("packet after cancellation")
				}
				done <- err
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("did not start")
			}
			if _, err := c.CommitLaunch(ctx, q); err != full {
				t.Fatal("commit overlapped", err)
			}
			if _, err := c.ReservePlacement(ctx, reservationRequest()); err != full {
				t.Fatal("reserve overlapped", err)
			}
			if _, err := c.PrepareLaunch(ctx, p); err != full {
				t.Fatal("prepare overlapped", err)
			}
			want := codes.Canceled
			switch action {
			case "drain":
				if err := c.drain(ctx); err != nil {
					t.Fatal(err)
				}
			case "caller":
				cancel()
			case "deadline":
				want = codes.DeadlineExceeded
			}
			select {
			case err := <-done:
				if status.Code(err) != want {
					t.Fatal("missed cancellation", err)
				}
			case <-ctx.Done():
				t.Fatal("operation stalled")
			}
			if action == "drain" {
				if _, err := c.PrepareLaunch(ctx, p); err != unavailable {
					t.Fatal("prepare after drain")
				}
				if _, err := c.CommitLaunch(ctx, q); err != unavailable {
					t.Fatal("commit after drain")
				}
			} else if _, err := c.ReservePlacement(ctx, reservationRequest()); err != nil {
				t.Fatal("slot not released", err)
			}
		})
	}
}
