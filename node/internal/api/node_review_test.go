package api

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestNodeReviewProof(t *testing.T) {
	const method = v1.Control_GetNodeReview_FullMethodName
	for _, role := range []string{"cli", "desktop"} {
		client, f := snapshotClient(t, role)
		f.server.desktopReview = role == "desktop"
		ctl := &control{auth: f.server, cfg: Config{DesktopReview: f.server.desktopReview, NodeReview: func(context.Context) (*v1.NodeReview, error) {
			return &v1.NodeReview{NetworkEnabled: true, Connections: 2}, nil
		}}}
		for _, change := range []string{"none", "boot", "profile", "nested"} {
			target := new(v1.NodeReview)
			invoke := func(ctx context.Context, path string, request, reply any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
				callback := func(ctx context.Context, req any) (any, error) {
					return ctl.GetNodeReview(ctx, req.(*v1.StatusRequest))
				}
				got, err := ctl.unary(ctx, request, &grpc.UnaryServerInfo{FullMethod: path}, callback)
				if err != nil {
					t.Fatal("valid review denied", err)
				}
				if _, err := ctl.unary(ctx, request, &grpc.UnaryServerInfo{FullMethod: path}, callback); err != denied {
					t.Fatal("replayed review proof allowed")
				}
				s := got.(*v1.NodeReview)
				switch change {
				case "boot":
					s.Generation--
				case "profile":
					s.Profile = "other"
				case "nested":
					s.Grants = []*v1.GrantStatus{{Binding: "incorrect"}}
				}
				proto.Merge(reply.(*v1.NodeReview), s)
				return nil
			}
			err := client.unary(f.ctx, method, &v1.StatusRequest{Header: f.header()}, target, nil, invoke)
			if change == "none" {
				if err != nil || target.Profile != f.server.profile || target.Generation != f.server.generation || target.Connections != 2 {
					t.Fatal("review lost profile or boot", err)
				}
			} else if err != denied || proto.Size(target) != 0 {
				t.Fatal("exposed invalid reply", change, err)
			}
		}
		signed, err := client.authenticated(f.ctx, v1.Control_GetProviderStatus_FullMethodName, &v1.StatusRequest{Header: f.header()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.server.authorize(f.ctx, method, signed.ControlRequest); err != denied {
			t.Fatal("substituted method proof accepted")
		}
	}
}

func TestNodeReviewLifecycle(t *testing.T) {
	f := authSetup(t)
	ctx := context.WithValue(context.WithValue(f.ctx, callerKey{}, "local"), roleKey{}, "desktop")
	ctl := &control{auth: f.server, halt: make(chan struct{})}
	req := &v1.StatusRequest{Header: f.header()}
	refuse := func(ctx context.Context, code codes.Code) {
		t.Helper()
		result, err := ctl.GetNodeReview(ctx, req)
		if result != nil || status.Code(err) != code || strings.Contains(err.Error(), "private-detail") {
			t.Fatal("expected redacted refusal", code)
		}
	}
	refuse(ctx, codes.Unauthenticated)
	f.server.desktopReview = true
	ctl.cfg.DesktopReview = true
	refuse(ctx, codes.FailedPrecondition)
	ctl.cfg.NodeReview = func(context.Context) (*v1.NodeReview, error) {
		return &v1.NodeReview{}, errors.New("private-detail")
	}
	refuse(ctx, codes.FailedPrecondition)
	ctl.cfg.NodeReview = func(context.Context) (*v1.NodeReview, error) {
		return &v1.NodeReview{Uncertain: 1}, nil
	}
	refuse(ctx, codes.FailedPrecondition)

	entered := make(chan struct{})
	done := make(chan error, 1)
	call, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ctl.cfg.NodeReview = func(ctx context.Context) (*v1.NodeReview, error) {
		close(entered)
		<-ctx.Done()
		return &v1.NodeReview{}, nil
	}
	go func() {
		result, err := ctl.GetNodeReview(call, req)
		if result != nil {
			err = errors.New("returned canceled result")
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-call.Done():
		t.Fatal("read did not begin")
	}
	refuse(ctx, codes.ResourceExhausted)
	cancel()
	select {
	case err := <-done:
		if status.Code(err) != codes.Canceled {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read did not cancel")
	}
	ctl.cfg.NodeReview = func(context.Context) (*v1.NodeReview, error) {
		ctl.mu.Lock()
		ctl.draining = true
		ctl.mu.Unlock()
		return &v1.NodeReview{}, nil
	}
	refuse(ctx, codes.FailedPrecondition)
	ctl.draining = false
	close(ctl.halt)
	refuse(ctx, codes.FailedPrecondition)
}
