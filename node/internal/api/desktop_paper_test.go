package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestDesktopPaperScope(t *testing.T) {
	c, f := activityControl(t)
	const method = v1.Control_QueryLocalPaper_FullMethodName
	q := &v1.InvokeRequest{Header: f.header(), Generation: c.auth.generation,
		Route: v1.InvokeRequest_ROUTE_SEARCH, Payload: []byte("search")}
	f.server.keys["lifecycle"] = secret{1}
	f.sign(t, "desktop", method, q)
	if _, err := f.server.authorize(f.ctx, method, q); status.Code(err) != codes.PermissionDenied {
		t.Fatal("enabled without opt-in", err)
	}
	c.auth.desktopPaper = true
	c.cfg.DesktopPaper = true
	ctx := context.WithValue(f.ctx, roleKey{}, "desktop")
	if a, err := c.GetActivity(ctx, &v1.StatusRequest{Header: f.header()}); err != nil || a.LocalPaper {
		t.Fatal("advertised a missing paper service")
	}
	c.cfg.Paper = localReadFunc(func(context.Context, string, []byte) ([]byte, error) {
		t.Fatal("activity started a worker")
		return nil, nil
	})
	for _, role := range []string{"cli", "lifecycle", "desktop"} {
		f.sign(t, role, method, q)
		_, err := f.server.authorize(f.ctx, method, q)
		if (role == "desktop" && err != nil) || (role != "desktop" && status.Code(err) != codes.PermissionDenied) {
			t.Fatal("wrong role", role, err)
		}
		if _, err := f.server.authorize(f.ctx, method, q); err != denied {
			t.Fatal("replayed challenge")
		}
	}
	for _, other := range []string{v1.Control_Invoke_FullMethodName, v1.Control_CancelInvocation_FullMethodName, v1.Control_QueryPublic_FullMethodName} {
		f.sign(t, "desktop", other, q)
		if _, err := f.server.authorize(f.ctx, other, q); status.Code(err) != codes.PermissionDenied {
			t.Fatal("broadened desktop scope", other)
		}
		f.sign(t, "desktop", other, q)
		if _, err := f.server.authorize(f.ctx, method, q); err != denied {
			t.Fatal("proof for a different method accepted")
		}
	}
	f.sign(t, "desktop", method, q)
	q.Payload[0]++
	if _, err := f.server.authorize(f.ctx, method, q); err != denied {
		t.Fatal("payload modification accepted")
	}
	for _, role := range []string{"cli", "desktop"} {
		ctx := context.WithValue(f.ctx, roleKey{}, role)
		got, err := c.GetActivity(ctx, &v1.StatusRequest{Header: f.header()})
		if err != nil || got.LocalPaper != (role == "desktop") || got.Status.Capabilities != capabilities(role) {
			t.Fatal("wrong activity scope", role, err)
		}
		req := &v1.WatchRequest{Header: f.header()}
		f.sign(t, role, v1.Control_WatchActivity_FullMethodName, req)
		stop := errors.New("first snapshot delivered")
		err = c.WatchActivity(req, watchSink[v1.Activity]{ctx: ctx, send: func(a *v1.Activity) error {
			if !proto.Equal(got, a) {
				t.Fatal("watch disagrees with unary activity")
			}
			return stop
		}})
		if err != stop {
			t.Fatal("no activity", err)
		}
	}
}

func TestDesktopPaperBoundary(t *testing.T) {
	c, f := activityControl(t)
	c.cfg.DesktopPaper, c.auth.desktopPaper = true, true
	ctx := context.WithValue(context.WithValue(f.ctx, roleKey{}, "desktop"), callerKey{}, "desktop-test")
	q := &v1.InvokeRequest{Header: f.header(), Generation: c.auth.generation,
		Route: v1.InvokeRequest_ROUTE_SEARCH, Payload: []byte("search")}
	if _, err := c.QueryLocalPaper(ctx, q); err != unavailable {
		t.Fatal("missing service", err)
	}
	calls := 0
	c.cfg.Paper = localReadFunc(func(ctx context.Context, route string, payload []byte) ([]byte, error) {
		calls++
		if route == "document" {
			if err := c.drain(ctx); err != nil {
				t.Fatal(err)
			}
			return []byte("Encrypted search"), nil
		}
		return []byte("p002\np003"), nil
	})
	for _, change := range []func(*v1.InvokeRequest){
		func(r *v1.InvokeRequest) { r.Generation++ },
		func(r *v1.InvokeRequest) { r.Header.Profile = "other" },
		func(r *v1.InvokeRequest) { r.Payload = nil },
		func(r *v1.InvokeRequest) { r.Payload = []byte{0xff} },
		func(r *v1.InvokeRequest) { r.Payload = []byte("x\ny") },
		func(r *v1.InvokeRequest) { r.Payload = []byte("x\u0085y") },
		func(r *v1.InvokeRequest) { r.Payload = bytes.Repeat([]byte("é"), 129) },
		func(r *v1.InvokeRequest) { r.Route = v1.InvokeRequest_ROUTE_DOCUMENT },
		func(r *v1.InvokeRequest) { r.Route = v1.InvokeRequest_ROUTE_UNSPECIFIED },
	} {
		bad := proto.Clone(q).(*v1.InvokeRequest)
		change(bad)
		if got, err := c.QueryLocalPaper(ctx, bad); got != nil || err == nil {
			t.Fatal("invalid call accepted")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.QueryLocalPaper(canceled, q); status.Code(err) != codes.Canceled || calls != 0 {
		t.Fatal("unauthorized or canceled call dispatched")
	}
	q.Payload = bytes.Repeat([]byte("é"), 128)
	got, err := c.QueryLocalPaper(ctx, q)
	if err != nil || got.RequestId != q.Header.RequestId || got.Generation != q.Generation ||
		string(got.Reply) != "p002\np003" || hex.EncodeToString(got.ComponentSha256) != paper.ComponentSHA256 {
		t.Fatal("invalid search result", err)
	}
	if _, err := c.QueryLocalPaper(ctx, q); err != duplicateInvocation || calls != 1 {
		t.Fatal("request ID reused")
	}
	q.Route, q.Payload = v1.InvokeRequest_ROUTE_DOCUMENT, []byte("p002")
	for range 2 {
		q.Header = f.header()
		if got, err := c.QueryLocalPaper(ctx, q); err != unavailable || got != nil || calls != 2 {
			t.Fatal("response or invocation after drain", err)
		}
	}
	if a, err := c.GetActivity(ctx, &v1.StatusRequest{Header: f.header()}); err != nil || a.LocalPaper {
		t.Fatal("service advertised during drain")
	}
}

func TestDesktopPaperClientBinding(t *testing.T) {
	client, f := snapshotClient(t, "desktop")
	f.server.desktopPaper = true
	for _, mode := range []string{"stale", "id", "boot", "digest", "malformed", "ok"} {
		q := &v1.InvokeRequest{Header: f.header(), Generation: f.server.generation,
			Route: v1.InvokeRequest_ROUTE_DOCUMENT, Payload: []byte("p002")}
		if mode == "stale" {
			q.Generation--
		}
		out := new(v1.InvokeResponse)
		dispatched := false
		err := client.unary(f.ctx, v1.Control_QueryLocalPaper_FullMethodName, q, out, nil,
			func(ctx context.Context, path string, raw, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
				dispatched = true
				if _, err := f.server.authorize(ctx, path, raw.(*v1.InvokeRequest)); err != nil {
					return err
				}
				out.Generation, out.RequestId, out.Reply = q.Generation, q.Header.RequestId, []byte("Encrypted search")
				out.ComponentSha256, _ = hex.DecodeString(paper.ComponentSHA256)
				switch mode {
				case "id":
					out.RequestId = "other"
				case "boot":
					out.Generation++
				case "digest":
					out.ComponentSha256[0] ^= 1
				case "malformed":
					out.Reply = []byte("private\x00")
				}
				return nil
			})
		if dispatched != (mode != "stale") || (err == nil) != (mode == "ok") ||
			(mode != "ok" && proto.Size(out) != 0) {
			t.Fatal("unexpected response", mode, err)
		}
	}
}
