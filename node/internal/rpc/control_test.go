package rpc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/rpc/workerv1"
)

func controlHeader() *controlv1.Header {
	return &controlv1.Header{Major: Major, Profile: "lab", RequestId: "id"}
}

func TestControlRequestEncoding(t *testing.T) {
	request := &controlv1.StopRequest{Header: controlHeader()}
	codec := controlCodec{}
	data, err := codec.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Free()
	raw := data.Materialize()
	var got controlv1.StopRequest
	if err := codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(raw[:3]), mem.SliceBuffer(raw[3:])}, &got); err != nil || !proto.Equal(request, &got) {
		t.Fatal("fragmented control request changed")
	}
	// Prefix the nested Header with additional fields, preserving its length.
	insert := func(fields ...byte) []byte {
		return bytes.Join([][]byte{{10, raw[1] + byte(len(fields))}, fields, raw[2:]}, nil)
	}
	replaceMajor := func(value ...byte) []byte {
		return bytes.Join([][]byte{{10, raw[1] + byte(len(value)-1), 8}, value, raw[4:]}, nil)
	}
	for _, tt := range []struct {
		name string
		wire []byte
		want error
	}{
		{"empty", nil, ErrSize},
		{"truncated", raw[:len(raw)-1], ErrControl},
		{"wrong major", replaceMajor(2), ErrVersion},
		{"conflicting header", append([]byte{10, 2, 8, 2}, raw...), ErrControl},
		{"conflicting major", insert(8, 2), ErrControl},
		{"unknown field", append(bytes.Clone(raw), 16, 1), ErrUnknown},
		{"nested unknown", insert(120, 1), ErrUnknown},
		{"invalid nonce wire type", insert(32, 1), ErrControl},
		{"nonminimal length", append([]byte{10, raw[1] | 128, 0}, raw[2:]...), ErrControl},
		{"nonminimal major", replaceMajor(129, 0), ErrControl},
		{"truncated uint32", replaceMajor(129, 128, 128, 128, 16), ErrControl},
		{"wrong order", bytes.Join([][]byte{raw[:2], raw[4:], raw[2:4]}, nil), ErrControl},
		{"oversized before merge", append(bytes.Repeat([]byte{10, 0}, MaxControlBytes/2), raw...), ErrSize},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dst := &controlv1.StopRequest{Header: &controlv1.Header{RequestId: "unchanged"}}
			original := proto.Clone(dst)
			if err := DecodeControl(tt.wire, dst); !errors.Is(err, tt.want) || !proto.Equal(dst, original) {
				t.Fatalf("unexpected result or partial decode: %v", err)
			}
		})
	}
}

func TestControlOnlyAcceptsV1Messages(t *testing.T) {
	data := fixture(t, "control-status")
	codec := controlCodec{}
	for _, dst := range []proto.Message{nil, (*controlv1.Status)(nil), &controlv1.Header{}, &workerv1.Frame{}} {
		if !errors.Is(DecodeControl(data, dst), ErrControl) {
			t.Fatal("accepted invalid control destination")
		}
		if _, err := codec.Marshal(dst); !errors.Is(err, ErrControl) {
			t.Fatal("encoded invalid control type")
		}
	}
	var snapshot controlv1.Status
	if err := DecodeControl(data, &snapshot); err != nil || snapshot.Generation != generation {
		t.Fatal("status fixture failed")
	}
	for _, change := range []func(*controlv1.Status){
		func(s *controlv1.Status) { s.Major = 2 },
		func(s *controlv1.Status) { s.Generation = 0 },
		func(s *controlv1.Status) { s.Profile = "../outside" },
		func(s *controlv1.Status) { s.State = controlv1.Status_STATE_UNSPECIFIED },
		func(s *controlv1.Status) { s.State = 99 },
		func(s *controlv1.Status) { s.ProtoReflect().SetUnknown([]byte{120, 1}) },
		func(s *controlv1.Status) { s.Capabilities = 512 },
	} {
		s := proto.Clone(&snapshot).(*controlv1.Status)
		change(s)
		raw, err := proto.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if DecodeControl(raw, &controlv1.Status{}) == nil {
			t.Fatal("accepted invalid snapshot")
		}
		if _, err := codec.Marshal(s); err == nil {
			t.Fatal("encoded invalid snapshot")
		}
	}
}

func TestControlSizeLimit(t *testing.T) {
	codec := controlCodec{}
	m := &controlv1.PlanRequest{Header: controlHeader(), ManifestYaml: make([]byte, MaxControlBytes)}
	if _, err := codec.Marshal(m); !errors.Is(err, ErrSize) {
		t.Fatal("encoded oversized request")
	}
	m.ManifestYaml = m.ManifestYaml[:len(m.ManifestYaml)-(proto.Size(m)-MaxControlBytes)]
	buf, err := codec.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Free()
	var dst controlv1.PlanRequest
	if buf.Len() != MaxControlBytes || codec.Unmarshal(buf, &dst) != nil || !proto.Equal(&dst, m) {
		t.Fatal("failed at exact byte limit")
	}
	if !errors.Is(codec.Unmarshal(append(buf, mem.SliceBuffer{0}), &dst), ErrSize) {
		t.Fatal("ignored extra segment")
	}
}

func FuzzDecodeControl(f *testing.F) {
	raw, err := proto.Marshal(&controlv1.PlanRequest{Header: controlHeader(), ManifestYaml: []byte("name: test")})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add(append([]byte{10, 2, 8, 2}, raw...))
	f.Fuzz(func(t *testing.T, data []byte) {
		var dst controlv1.PlanRequest
		if err := DecodeControl(data, &dst); err != nil {
			if dst.Header != nil || dst.ManifestYaml != nil {
				t.Fatal("partial control request")
			}
			return
		}
		encoded, err := (controlCodec{}).Marshal(&dst)
		if err != nil {
			t.Fatal("cannot encode accepted request")
		}
		defer encoded.Free()
		if !bytes.Equal(encoded.Materialize(), data) {
			t.Fatal("noncanonical request accepted")
		}
	})
}

type fixtureControlServer struct {
	controlv1.UnimplementedControlServer
	calls atomic.Int32
}

func (s *fixtureControlServer) GetStatus(context.Context, *controlv1.StatusRequest) (*controlv1.Status, error) {
	s.calls.Add(1)
	return &controlv1.Status{Major: Major, Generation: generation, Profile: "lab", State: controlv1.Status_STATE_READY}, nil
}

func (s *fixtureControlServer) Watch(_ *controlv1.WatchRequest, stream grpc.ServerStreamingServer[controlv1.Status]) error {
	s.calls.Add(1)
	return stream.Send(&controlv1.Status{Major: Major, Generation: generation, Profile: "lab", State: controlv1.Status_STATE_DRAINING})
}

// Inject test bytes on one side of the in-memory connection, bypassing its
// outbound validation so that the other side must enforce the wire contract.
type fixedOutput struct {
	controlCodec
	data []byte
}

func (f fixedOutput) Marshal(any) (mem.BufferSlice, error) {
	return mem.BufferSlice{mem.SliceBuffer(f.data)}, nil
}

func fixtureControlClient(t *testing.T, service *fixtureControlServer, opts ...grpc.ServerOption) controlv1.ControlClient {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(opts...)
	controlv1.RegisterControlServer(server, service)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				t.Error("control test server failed")
			}
		case <-time.After(3 * time.Second):
			t.Error("control test server did not stop")
		}
	})
	// This test-only dialer can reach only the process-local memory listener.
	conn, err := grpc.NewClient("passthrough:///memory",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()), ControlDialOption())
	if err != nil {
		t.Fatal("create in-memory client")
	}
	t.Cleanup(func() { _ = conn.Close() })
	return controlv1.NewControlClient(conn)
}

func TestGRPCControlWire(t *testing.T) {
	service := &fixtureControlServer{}
	client := fixtureControlClient(t, service, ControlServerOptions()...)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request := &controlv1.StatusRequest{Header: controlHeader()}
	got, err := client.GetStatus(ctx, request)
	if err != nil || got.GetGeneration() != generation {
		t.Fatal("unary status failed")
	}
	stream, err := client.Watch(ctx, &controlv1.WatchRequest{Header: controlHeader()})
	if err != nil {
		t.Fatal("open status stream")
	}
	if got, err := stream.Recv(); err != nil || got.GetState() != controlv1.Status_STATE_DRAINING {
		t.Fatal("streamed snapshot failed")
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatal("unexpected second snapshot")
	}
	raw, err := proto.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := append([]byte{10, 2, 8, 2}, raw...)
	override := grpc.ForceCodecV2(fixedOutput{data: duplicate})
	if _, err := client.GetStatus(ctx, request, override); status.Code(err) != codes.Internal {
		t.Fatal("server accepted conflicting control headers")
	}
	big := grpc.ForceCodecV2(fixedOutput{data: make([]byte, MaxControlBytes+1)})
	if _, err := client.GetStatus(ctx, request, big, grpc.MaxCallSendMsgSize(MaxControlBytes+1)); status.Code(err) != codes.ResourceExhausted {
		t.Fatal("missing transport receive limit")
	}
	if service.calls.Load() != 2 {
		t.Fatal("malformed request reached service")
	}
	bad := fixedOutput{data: append([]byte{8, 2}, fixture(t, "control-status")...)}
	other := fixtureControlClient(t, &fixtureControlServer{}, grpc.ForceServerCodecV2(bad))
	if _, err := other.GetStatus(ctx, request); status.Code(err) != codes.Internal {
		t.Fatal("client accepted status with conflicting major versions")
	}
}

func TestReferenceControl(t *testing.T) {
	codec := controlCodec{}
	const generation = 9007199254740993
	r := &controlv1.InvokeResponse{RequestId: "id", Generation: generation, ComponentSha256: bytes.Repeat([]byte{1}, 32), Reply: []byte{}}
	for _, message := range []proto.Message{
		&controlv1.InvokeRequest{Header: controlHeader(), Generation: generation, Route: controlv1.InvokeRequest_ROUTE_DOCUMENT, Payload: []byte("p002")},
		&controlv1.CancelInvocationRequest{Header: controlHeader(), Generation: generation, InvocationId: "lookup-1"}, r,
	} {
		body, err := codec.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		dst := message.ProtoReflect().New().Interface()
		if err := codec.Unmarshal(body, dst); err != nil || !proto.Equal(message, dst) {
			t.Fatal("reference roundtrip", err)
		}
		body.Free()
	}
	for _, change := range []func(*controlv1.InvokeResponse){
		func(m *controlv1.InvokeResponse) { m.Reply = nil },
		func(m *controlv1.InvokeResponse) { m.Generation = 0 },
		func(m *controlv1.InvokeResponse) { m.ComponentSha256 = make([]byte, 31) },
		func(m *controlv1.InvokeResponse) { m.Reply = make([]byte, 65537) },
		func(m *controlv1.InvokeResponse) { m.RequestId = "../bad" },
	} {
		bad := proto.Clone(r).(*controlv1.InvokeResponse)
		change(bad)
		if _, err := codec.Marshal(bad); !errors.Is(err, ErrControl) {
			t.Fatal("unchecked invocation reply", err)
		}
		encoded, _ := proto.Marshal(bad)
		if err := codec.Unmarshal(mem.BufferSlice{mem.SliceBuffer(encoded)}, new(controlv1.InvokeResponse)); !errors.Is(err, ErrControl) {
			t.Fatal("accepted invalid incoming reply", err)
		}
	}
}
