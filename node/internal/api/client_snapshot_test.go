package api

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func snapshotClient(t *testing.T, role string) (*Client, authCase) {
	t.Helper()
	f := authSetup(t)
	f.server.now = time.Now
	f.server.generation = 1<<53 + 1
	ep := privateEndpoint(t)
	key, err := ep.key(role, true)
	if err != nil {
		t.Fatal(err)
	}
	f.server.keys[role] = key
	c := &Client{ep: ep, role: role, ControlClient: challengeTransport{
		reply: func(req *v1.ChallengeRequest) *v1.ChallengeResponse {
			reply, err := f.server.challenge(f.ctx, req)
			if err != nil {
				t.Error(err)
			}
			return reply
		},
	}}
	return c, f
}

func snapshotReply(c *Client, method string, generation uint64, change string) proto.Message {
	s := &v1.Status{Major: rpc.Major, Profile: c.ep.profile, Generation: generation,
		Cursor: 1, State: v1.Status_STATE_READY, ActiveJobs: 2, Capabilities: capabilities(c.role)}
	switch change {
	case "old":
		s.Generation--
	case "new":
		s.Generation++
	case "profile":
		s.Profile = "other"
	case "role":
		if c.role == "cli" {
			s.Capabilities = capabilities("desktop")
		} else {
			s.Capabilities = capabilities("cli")
		}
	}
	if method == v1.Control_GetActivity_FullMethodName || method == v1.Control_WatchActivity_FullMethodName {
		return &v1.Activity{Status: s, ReservedSlots: 2}
	}
	return s
}

func TestClientSnapshotUnaryBinding(t *testing.T) {
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		c, f := snapshotClient(t, role)
		for _, method := range []string{v1.Control_GetStatus_FullMethodName, v1.Control_GetActivity_FullMethodName} {
			for _, change := range []string{"valid", "old", "new", "profile", "role"} {
				reply := snapshotReply(c, method, f.server.generation, change)
				invoke := func(ctx context.Context, path string, req, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
					// Even a successful response with the lifecycle mask must be refused.
					if role != "lifecycle" {
						_, err := f.server.authorize(ctx, path, req.(*v1.StatusRequest))
						return err
					}
					return nil
				}
				err := c.unary(f.ctx, method, &v1.StatusRequest{Header: f.header()}, reply, nil, invoke)
				if change == "valid" && role != "lifecycle" {
					if err != nil || proto.Size(reply) == 0 {
						t.Fatalf("refused %s %s: %v", role, method, err)
					}
				} else if err != denied || proto.Size(reply) != 0 {
					t.Fatalf("exposed %s %s with %s binding: %v", role, method, change, err)
				}
			}
		}
	}
}

type snapshotSource struct {
	grpc.ClientStream
	ctx     context.Context
	frames  []proto.Message
	request *v1.WatchRequest
}

func (s *snapshotSource) SendMsg(req any) error {
	s.request = req.(*v1.WatchRequest)
	return nil
}

func (s *snapshotSource) RecvMsg(dst any) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if len(s.frames) == 0 {
		return io.EOF
	}
	proto.Merge(dst.(proto.Message), s.frames[0])
	s.frames = s.frames[1:]
	return nil
}

func openSnapshotWatch(t *testing.T, f authCase, c *Client, method string, frames ...proto.Message) (grpc.ClientStream, context.Context) {
	t.Helper()
	source := &snapshotSource{frames: frames}
	start := func(ctx context.Context, _ *grpc.StreamDesc, _ *grpc.ClientConn, _ string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
		source.ctx = ctx
		return source, nil
	}
	stream, err := c.stream(f.ctx, nil, nil, method, start)
	if err != nil {
		t.Fatal(err)
	}
	// A stale resume request is legal. The challenge pins the current boot.
	req := &v1.WatchRequest{Header: f.header(), Generation: f.server.generation - 1, AfterCursor: 100}
	if err := stream.SendMsg(req); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.authorize(f.ctx, method, source.request); err != nil {
		t.Fatal(err)
	}
	return stream, source.ctx
}

func TestClientSnapshotWatchRejectsMismatchesOnEveryFrame(t *testing.T) {
	c, f := snapshotClient(t, "cli")
	for _, method := range []string{v1.Control_Watch_FullMethodName, v1.Control_WatchActivity_FullMethodName} {
		for _, change := range []string{"old", "new", "profile", "role"} {
			for _, validFirst := range []bool{false, true} {
				valid := snapshotReply(c, method, f.server.generation, "valid")
				frames := []proto.Message{snapshotReply(c, method, f.server.generation, change)}
				if validFirst {
					frames = append([]proto.Message{valid}, frames...)
				}
				stream, ctx := openSnapshotWatch(t, f, c, method, frames...)
				if validFirst {
					dst := valid.ProtoReflect().New().Interface()
					if err := stream.RecvMsg(dst); err != nil || !proto.Equal(dst, valid) {
						t.Fatal("failed to resume across restart", err)
					}
				}
				dst := valid.ProtoReflect().New().Interface()
				if err := stream.RecvMsg(dst); err != denied || proto.Size(dst) != 0 || !errors.Is(ctx.Err(), context.Canceled) {
					t.Fatalf("retained %s stream or reply after %s mismatch: %v", method, change, err)
				}
			}
		}
	}
}

func TestClientSnapshotConcurrentStreamPins(t *testing.T) {
	c, f := snapshotClient(t, "desktop")
	var group sync.WaitGroup
	ready := make(chan struct{})
	for range 8 {
		for _, method := range []string{v1.Control_Watch_FullMethodName, v1.Control_WatchActivity_FullMethodName} {
			want := snapshotReply(c, method, f.server.generation, "valid")
			stream, _ := openSnapshotWatch(t, f, c, method, want)
			f.server.generation++
			group.Go(func() {
				<-ready
				dst := want.ProtoReflect().New().Interface()
				if err := stream.RecvMsg(dst); err != nil || !proto.Equal(dst, want) {
					t.Error("another watch changed this stream's boot pin", err)
				}
				if err := stream.RecvMsg(dst); err != io.EOF {
					t.Error("transport error replaced", err)
				}
			})
		}
	}
	close(ready)
	group.Wait()
}
