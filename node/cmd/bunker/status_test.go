package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestActivityArguments(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, name := range []string{"status", "watch"} {
		controlFailure(t, ctx, nil, context.Canceled, name, "--profile", dir, "--activity")
		controlFailure(t, t.Context(), nil, errArguments, name, "--profile", dir, "--activity="+privateMarker)
	}
	controlFailure(t, t.Context(), nil, errArguments, "watch", "--profile", dir, "--activity", "--after-cursor", "1")
	controlFailure(t, t.Context(), nil, errArguments, "drain", "--profile", dir, "--activity")
}

func activityFrame(total, reserved uint32) *pb.Activity {
	return &pb.Activity{Status: &pb.Status{
		Major: rpc.Major, Profile: "lab", Generation: 9007199254740993, Cursor: 9,
		State: pb.Status_STATE_READY, ActiveJobs: total, ConnectedPeers: 2, Capabilities: 15,
	}, ReservedSlots: reserved}
}

func TestActivitySnapshot(t *testing.T) {
	o := controlOptions{activity: true}
	for _, tc := range []struct {
		total, reserved uint32
		fields          string
	}{
		{0, 0, `"activeJobs":0,"reservedSlots":0`},
		{3, 0, `"activeJobs":3,"reservedSlots":0`},
		{3, 2, `"activeJobs":1,"reservedSlots":2`},
		{256, 256, `"activeJobs":0,"reservedSlots":256`},
	} {
		snapshot := activityFrame(tc.total, tc.reserved)
		var out bytes.Buffer
		want := `{"major":1,"profile":"lab","generation":"9007199254740993","cursor":"9","state":"STATE_READY",` +
			tc.fields + `,"connectedPeers":2,"capabilities":15}` + "\n"
		if err := o.writeSnapshot(json.NewEncoder(&out), "lab", snapshot); err != nil || out.String() != want {
			t.Fatal("incorrect activity projection", err)
		}
		if snapshot.Status.ActiveJobs != tc.total || snapshot.ReservedSlots != tc.reserved {
			t.Fatal("mutated daemon snapshot")
		}
	}
}

func TestActivityRejectsInvalidSnapshot(t *testing.T) {
	o := controlOptions{activity: true}
	for _, mutate := range []func(*pb.Activity){
		func(a *pb.Activity) { a.Status = nil },
		func(a *pb.Activity) { a.ReservedSlots = 4 },
		func(a *pb.Activity) { a.Status.ActiveJobs, a.ReservedSlots = 257, 257 },
		func(a *pb.Activity) { a.Status.Generation = 0 },
		func(a *pb.Activity) { a.Status.Major++ },
		func(a *pb.Activity) { a.Status.Profile = privateMarker },
		func(a *pb.Activity) { a.Status.State = pb.Status_STATE_UNSPECIFIED },
		func(a *pb.Activity) { a.Status.State = pb.Status_State(77) },
		func(a *pb.Activity) { a.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
		func(a *pb.Activity) { a.Status.ProtoReflect().SetUnknown([]byte{0x78, 1}) },
	} {
		a := activityFrame(3, 2)
		mutate(a)
		var out bytes.Buffer
		if !errors.Is(o.writeSnapshot(json.NewEncoder(&out), "lab", a), errReply) || out.Len() != 0 {
			t.Fatal("exposed invalid activity")
		}
	}
	if !errors.Is(o.writeSnapshot(json.NewEncoder(io.Discard), "lab", nil), errReply) {
		t.Fatal("accepted missing activity")
	}
}

// Only the new methods are implemented. A fallback to the legacy RPCs would
// incorrectly turn an unknown reservation count into a reported zero.
type activityClient struct {
	pb.ControlClient
	grpc.ClientStream
	frames []*pb.Activity
	fail   error
}

func (c *activityClient) GetActivity(context.Context, *pb.StatusRequest, ...grpc.CallOption) (*pb.Activity, error) {
	return c.Recv()
}

func (c *activityClient) WatchActivity(_ context.Context, req *pb.WatchRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[pb.Activity], error) {
	if req.Generation != 2 || req.AfterCursor != 20 {
		return nil, errors.New("lost resume position")
	}
	return c, nil
}

func (c *activityClient) Recv() (*pb.Activity, error) {
	if len(c.frames) == 0 {
		if c.fail != nil {
			return nil, c.fail
		}
		return nil, io.EOF
	}
	frame := c.frames[0]
	c.frames = c.frames[1:]
	return frame, nil
}

func TestActivityRPCs(t *testing.T) {
	header := &pb.Header{Profile: "lab"}
	statusReq := &pb.StatusRequest{Header: header}
	watchReq := &pb.WatchRequest{Header: header, Generation: 2, AfterCursor: 20}
	o := controlOptions{activity: true}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	first, next, restarted := activityFrame(3, 2), activityFrame(3, 1), activityFrame(1, 0)
	next.Status.Cursor++
	restarted.Status.Generation++
	restarted.Status.Cursor = 1
	client := &activityClient{frames: []*pb.Activity{first}}
	if err := o.showStatus(t.Context(), client, statusReq, enc); err != nil || !strings.Contains(out.String(), `"activeJobs":1,"reservedSlots":2`) {
		t.Fatal("activity status", err)
	}
	line := out.String()
	for _, tc := range []struct {
		frames []*pb.Activity
		once   bool
		lines  int
		want   error
	}{
		{[]*pb.Activity{first, next}, false, 2, nil},
		{[]*pb.Activity{first, next, restarted}, false, 2, errReply},
		{[]*pb.Activity{first, next}, true, 1, nil},
		{[]*pb.Activity{first, first}, false, 1, errReply},
		{[]*pb.Activity{first, next, first}, false, 2, errReply},
		{[]*pb.Activity{first, restarted, first}, false, 1, errReply},
		{[]*pb.Activity{first, nil}, false, 1, errReply},
	} {
		out.Reset()
		o.once, client.frames = tc.once, tc.frames
		err := o.watchStatus(t.Context(), client, watchReq, enc)
		if !errors.Is(err, tc.want) || !strings.HasPrefix(out.String(), line) ||
			strings.Count(out.String(), "\n") != tc.lines || (tc.once && len(client.frames) != 1) {
			t.Fatal("activity stream ordering or termination", err)
		}
	}
	out.Reset()
	client.frames = nil
	for _, fail := range []error{io.EOF, status.Error(codes.Unimplemented, privateMarker), context.Canceled} {
		client.fail = fail
		for _, err := range []error{o.showStatus(t.Context(), client, statusReq, enc), o.watchStatus(t.Context(), client, watchReq, enc)} {
			if err == nil || strings.Contains(err.Error(), privateMarker) || out.Len() != 0 ||
				(fail == context.Canceled && !errors.Is(err, context.Canceled)) {
				t.Fatal("unavailable activity leaked or silently succeeded")
			}
		}
	}
}
