package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/placement"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func reservationRequest() *v1.ReservePlacementRequest {
	return &v1.ReservePlacementRequest{Header: &v1.Header{Major: rpc.Major, Profile: "p", RequestId: "reserve"},
		Generation: readGeneration, DeploymentId: "dep-" + strings.Repeat("a", 32), SelectionSha256: bytes.Repeat([]byte{7}, 32)}
}

// Exercise both signed interceptors. The transport and the callback that
// contacts providers are test doubles. Each new call needs a fresh proof.
func TestReservePlacementAuthenticated(t *testing.T) {
	const method = v1.Control_ReservePlacement_FullMethodName
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		client, f := snapshotClient(t, role)
		c, _ := readControl(t, nil)
		c.auth = f.server
		r := reservationRequest()
		r.Header = f.header()
		key := f.server.keys[role]
		wantCaller := fmt.Sprintf("%s-%x", role, sha256.Sum256(key[:]))
		var calls int
		receipt := [3][32]byte{{1}, {2}, {3}}
		c.cfg.ReservePlacement = func(ctx context.Context, caller, deployment string, digest [32]byte) ([3][32]byte, error) {
			calls++
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > challengeTTL || ctx.Err() != nil || caller != wantCaller || deployment != r.DeploymentId || digest != [32]byte(r.SelectionSha256) {
				t.Fatal("wrong deadline, caller or selection")
			}
			return receipt, nil
		}
		var change func(*v1.ReservePlacementResponse)
		invoke := func(ctx context.Context, path string, req, reply any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
			got, err := c.unary(ctx, req, &grpc.UnaryServerInfo{FullMethod: path}, func(ctx context.Context, msg any) (any, error) {
				return c.ReservePlacement(ctx, msg.(*v1.ReservePlacementRequest))
			})
			if err != nil {
				return err
			}
			res := reply.(*v1.ReservePlacementResponse)
			proto.Merge(res, got.(proto.Message))
			if change != nil {
				change(res)
			}
			return nil
		}
		reply := &v1.ReservePlacementResponse{}
		err := client.unary(f.ctx, method, r, reply, nil, invoke)
		if role != "cli" {
			if status.Code(err) != codes.PermissionDenied || calls != 0 || proto.Size(reply) != 0 {
				t.Fatal("non-CLI reservation")
			}
			continue
		}
		if err != nil || calls != 1 || rpc.CheckReservation(r, reply) != nil || [32]byte(reply.ReceiptSha256[2]) != receipt[2] {
			t.Fatal("missing bound response", err)
		}
		reply.Reset()
		r.Generation--
		if err := client.unary(f.ctx, method, r, reply, nil, invoke); err != unavailable || calls != 1 {
			t.Fatal("used earlier boot", err)
		}
		r.Generation++
		for _, change = range []func(*v1.ReservePlacementResponse){
			func(r *v1.ReservePlacementResponse) { r.RequestId += "x" },
			func(r *v1.ReservePlacementResponse) { r.Generation++ },
			func(r *v1.ReservePlacementResponse) { r.SelectionSha256[0] ^= 1 },
			func(r *v1.ReservePlacementResponse) { r.DeploymentId = "dep-" + strings.Repeat("b", 32) },
			func(r *v1.ReservePlacementResponse) { r.ReceiptSha256 = r.ReceiptSha256[:2] },
		} {
			if err := client.unary(f.ctx, method, r, reply, nil, invoke); err != denied || proto.Size(reply) != 0 {
				t.Fatal("exposed unbound reply", err)
			}
		}
	}
}

func TestReservePlacementAuthProof(t *testing.T) {
	const method = v1.Control_ReservePlacement_FullMethodName
	if unaryTimeout(method, 5*time.Second) != 15*time.Second || unaryTimeout(method+"/other", 5*time.Second) != 5*time.Second || required(method) != 0 {
		t.Fatal("method deadline or capability scope")
	}
	f := authSetup(t)
	for _, change := range []func(*v1.ReservePlacementRequest){
		func(r *v1.ReservePlacementRequest) { r.Generation++ },
		func(r *v1.ReservePlacementRequest) { r.Standby = true },
		func(r *v1.ReservePlacementRequest) { r.SelectionSha256[0] ^= 1 },
		func(r *v1.ReservePlacementRequest) { r.DeploymentId = "dep-" + strings.Repeat("b", 32) },
	} {
		r := reservationRequest()
		r.Header, r.Generation = f.header(), f.server.generation
		f.sign(t, "cli", method, r)
		change(r)
		if _, err := f.server.authorize(f.ctx, method, r); err != denied {
			t.Fatal("altered reservation authorized")
		}
	}
	r := reservationRequest()
	r.Header, r.Generation = f.header(), f.server.generation
	f.sign(t, "cli", v1.Control_LockPlacement_FullMethodName, r)
	if _, err := f.server.authorize(f.ctx, method, r); err != denied {
		t.Fatal("selection proof authorized reservations")
	}
}

func TestReservePlacementClosed(t *testing.T) {
	c, ctx := readControl(t, nil)
	r := reservationRequest()
	if reply, err := c.ReservePlacement(ctx, r); err != unavailable || reply != nil {
		t.Fatal("enabled by default", err)
	}
	var calls int
	c.cfg.ReservePlacement = func(context.Context, string, string, [32]byte) ([3][32]byte, error) {
		calls++
		if calls == 1 {
			return [3][32]byte{{1}, {2}}, errors.New("private reason")
		}
		return [3][32]byte{{1}, {2}, {1}}, nil
	}
	r.Generation--
	if reply, err := c.ReservePlacement(ctx, r); err != unavailable || reply != nil || calls != 0 {
		t.Fatal("server accepted stale boot")
	}
	r.Generation++
	for n := 1; n <= 2; n++ {
		if reply, err := c.ReservePlacement(ctx, r); err != unavailable || reply != nil || calls != n {
			t.Fatal("exposed partial reply or private reason")
		}
	}
	c.cfg.ReservePlacement = func(context.Context, string, string, [32]byte) ([3][32]byte, error) {
		return [3][32]byte{}, fmt.Errorf("private reason: %w", placement.ErrOfferExpired)
	}
	if reply, err := c.ReservePlacement(ctx, r); status.Code(err) != codes.OutOfRange ||
		reply != nil || strings.Contains(err.Error(), "private reason") {
		t.Fatal("incorrect offer expiration disclosure")
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if reply, err := c.ReservePlacement(ctx, r); err == nil || reply != nil || calls != 2 {
		t.Fatal("pre-canceled request reached provider")
	}
}

func TestReservePlacementInterruption(t *testing.T) {
	for _, mode := range []string{"drain", "stop", "deployment", "caller"} {
		t.Run(mode, func(t *testing.T) {
			c, ctx := readControl(t, nil)
			ctx, finish := context.WithTimeout(ctx, 3*time.Second)
			defer finish()
			r := reservationRequest()
			if mode == "deployment" {
				db, err := storage.Open(ctx, privateEndpoint(t).dir)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				i, err := db.BeginIntent(ctx, "cli-a", "deploy", [32]byte{1}, strings.Repeat("a", 64))
				if err != nil {
					t.Fatal(err)
				}
				c.cfg.State = db
				r.DeploymentId = i.ID
				c.cfg.RequesterDeployment = i.ID
			}
			started, stopped, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			c.cfg.ReservePlacement = func(job context.Context, _, _ string, _ [32]byte) ([3][32]byte, error) {
				close(started)
				<-job.Done()
				close(stopped)
				select {
				case <-release:
				case <-ctx.Done():
				}
				return [3][32]byte{{1}, {2}, {3}}, nil
			}
			active, cancel := context.WithCancel(ctx)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				reply, err := c.ReservePlacement(active, r)
				if reply != nil {
					t.Error("receipt after cancellation")
				}
				done <- err
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("did not start")
			}
			if _, err := c.ReservePlacement(ctx, r); err != full {
				t.Fatal("overlapping operation", err)
			}
			switch mode {
			case "drain":
				if err := c.drain(ctx); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Stop(context.WithValue(ctx, roleKey{}, "lifecycle"), &v1.StopRequest{Header: r.Header}); err != unavailable {
					t.Fatal("lifecycle stop interrupted cleanup")
				}
			case "stop":
				c.signalStop()
			case "deployment":
				q := &v1.CancelRequest{Header: r.Header, OperationId: r.DeploymentId}
				if _, err := c.Cancel(context.WithValue(ctx, callerKey{}, "cli-b"), q); err == nil {
					t.Fatal("other caller canceled")
				}
				if _, err := c.Cancel(ctx, q); err != nil {
					t.Fatal(err)
				}
				if got, _ := c.snapshot(); got.State != v1.Status_STATE_DRAINING {
					t.Fatal("cancelled requester did not drain")
				}
			case "caller":
				cancel()
			}
			select {
			case <-stopped:
			case <-ctx.Done():
				t.Fatal("did not stop callback")
			}
			close(release)
			select {
			case err := <-done:
				if status.Code(err) != codes.Canceled {
					t.Fatal("reservation escaped cancellation", err)
				}
			case <-ctx.Done():
				t.Fatal("did not finish")
			}
			if mode == "drain" || mode == "stop" {
				if _, err := c.ReservePlacement(ctx, r); err != unavailable {
					t.Fatal("new operation after shutdown")
				}
			}
		})
	}
}
