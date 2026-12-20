package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"sync/atomic"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const storageMethod = v1.Control_PrivateStorage_FullMethodName

func runStorageRequest(h *v1.Header) *v1.PrivateStorageRequest {
	return &v1.PrivateStorageRequest{Header: h, Action: "run", Owner: agentPin(1), Agent: agentPin(2),
		Seed: agentPin(3), Data: agentPin(4), Local: agentPin(5), Certificate: []byte{1},
		Name: "counter", File: "/private/agent.wasm", Component: agentPin(6), Revision: 3}
}

func storageCleared(q *v1.PrivateStorageRequest) bool {
	return q != nil && bytes.Equal(q.Seed, agentPin(0)) && bytes.Equal(q.Data, agentPin(0)) && bytes.Equal(q.Local, agentPin(0))
}

func TestPrivateStorageServerScopeAndCleanup(t *testing.T) {
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	c := &control{auth: f.server, halt: make(chan struct{})}
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		q := runStorageRequest(f.header())
		f.sign(t, role, storageMethod, q)
		_, err := c.unary(f.ctx, q, &grpc.UnaryServerInfo{FullMethod: storageMethod}, func(ctx context.Context, in any) (any, error) {
			return c.PrivateStorage(ctx, in.(*v1.PrivateStorageRequest))
		})
		want := codes.PermissionDenied
		if role == "cli" {
			want = codes.Unimplemented
		}
		if status.Code(err) != want || !storageCleared(q) {
			t.Fatal(role, "unexpected access or retained keys", err)
		}
	}
	for _, call := range []struct {
		method string
		req    rpc.ControlRequest
	}{
		{storageMethod, &v1.StatusRequest{Header: f.header()}},
		{v1.Control_GetStatus_FullMethodName, runStorageRequest(f.header())},
	} {
		f.sign(t, "cli", call.method, call.req)
		if _, err := f.server.authorize(f.ctx, call.method, call.req); status.Code(err) != codes.PermissionDenied {
			t.Fatal("wrong message for storage method accepted")
		}
	}
	if unaryTimeout(storageMethod, time.Second) < 10*time.Minute {
		t.Fatal("transfer deadline shorter than an upload lease")
	}
}

func TestPrivateStorageClientResponseBinding(t *testing.T) {
	c, f := snapshotClient(t, "cli")
	for _, fail := range []bool{false, true} {
		original := runStorageRequest(c.Header(""))
		var signed *v1.PrivateStorageRequest
		out := new(v1.PrivateStorageReply)
		err := c.unary(f.ctx, storageMethod, original, out, nil, func(_ context.Context, _ string, req, reply any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
			signed = req.(*v1.PrivateStorageRequest)
			if signed == original || len(signed.Header.Proof) != 32 || !bytes.Equal(signed.Seed, original.Seed) {
				t.Fatal("signed request not independently bound")
			}
			if fail {
				return status.Error(codes.Aborted, "changed")
			}
			r := reply.(*v1.PrivateStorageReply)
			r.RequestId = "another-request"
			r.Result = []byte(`{"revision":5}`)
			return nil
		})
		if err == nil || out.Result != nil || !storageCleared(signed) || !bytes.Equal(original.Seed, agentPin(3)) {
			t.Fatal("invalid reply or leaked request copy")
		}
	}
}

func TestPrivateStorageSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	dir := privateEndpoint(t).dir
	db, err := storage.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.BindPeer(ctx, testkit.NewSigner(t).Public); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server, err := Start(Config{State: db, Dir: dir, DesktopLifecycle: true,
		PrivateStorage: func(ctx context.Context, q *v1.PrivateStorageRequest) (*v1.PrivateStorageReply, error) {
			calls.Add(1)
			if ctx.Value(roleKey{}) != "cli" || q.Header.RequestId == "" || len(q.Header.Proof) != 32 || !bytes.Equal(q.Owner, agentPin(1)) {
				return nil, denied
			}
			switch q.Action {
			case "discover":
				if len(q.Agent)+len(q.Certificate)+len(q.Seed)+len(q.Data)+len(q.Local) != 0 {
					return nil, denied
				}
				return &v1.PrivateStorageReply{RequestId: q.Header.RequestId, Result: []byte(`{"agents":[]}`)}, nil
			case "run":
				if q.Revision != 3 || !bytes.Equal(q.Component, agentPin(6)) || !bytes.Equal(q.Local, agentPin(5)) || q.Name != "counter" || q.File != "/private/agent.wasm" {
					return nil, denied
				}
				return &v1.PrivateStorageReply{RequestId: q.Header.RequestId, Result: []byte(`{"revision":4}`)}, nil
			}
			return nil, denied
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := server.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	}()
	for _, role := range []string{"desktop", "lifecycle", "cli"} {
		client, err := Dial(ctx, dir, role)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		for _, q := range []*v1.PrivateStorageRequest{
			{Header: client.Header(""), Owner: agentPin(1), Action: "discover"}, runStorageRequest(client.Header("")),
		} {
			r, err := client.PrivateStorage(ctx, q)
			if role != "cli" {
				if status.Code(err) != codes.PermissionDenied || r != nil {
					t.Fatal("unexpected access", role, err)
				}
				continue
			}
			if err != nil || r.GetRequestId() != q.Header.RequestId || rpc.CheckPrivateStorageReply(r) != nil {
				t.Fatal("authenticated storage request", q.Action, err)
			}
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected storage call count", calls.Load())
	}
}
