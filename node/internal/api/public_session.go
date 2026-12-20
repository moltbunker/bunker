package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"time"

	"bunker.local/node/internal/gateway"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const readerLifetime = 15 * time.Minute

func checkPublicReader(q *v1.PublicReaderRequest, r *v1.PublicReaderReady) error {
	if q == nil || rpc.CheckPublicReaderReady(r) != nil || r.RequestId != q.Header.GetRequestId() || r.Generation != q.Generation ||
		q.TorOffline != (r.LoopbackPort != 0) {
		return denied
	}
	if left := time.Until(time.UnixMilli(r.ExpiresMs)); left <= 0 || left > readerLifetime {
		return denied
	}
	return nil
}

func (c *control) readerWindow(ctx context.Context, q *v1.PublicReaderRequest) (time.Time, error) {
	if q.Generation != c.auth.generation || c.cfg.PublicReader == nil {
		return time.Time{}, unavailable
	}
	req := &v1.AvailabilityRequest{Header: q.Header, Generation: q.Generation}
	a, err := c.GetAvailability(ctx, req)
	if err != nil {
		return time.Time{}, err
	}
	_, object, err := routing.ParsePinned(q.Uri)
	if err != nil || rpc.CheckAvailability(req, a) != nil || a.Reader == nil || a.Window != v1.Availability_WINDOW_ELIGIBLE ||
		!bytes.Equal(a.ReleaseSha256, object[:]) || !bytes.Equal(a.ActivationSha256, q.Activation) {
		return time.Time{}, unavailable
	}
	now := time.Now()
	left := time.UnixMilli(a.CutoffMs).Sub(now)
	if left <= 0 {
		return time.Time{}, unavailable
	}
	return now.Add(min(readerLifetime, left)), nil
}

// The authenticated stream owns one listener. Closing the CLI revokes the
// session. Each public request goes through the normal invocation budget.
func (c *control) ServePublicReader(q *v1.PublicReaderRequest, stream grpc.ServerStreamingServer[v1.PublicReaderReady]) error {
	g, err := c.auth.authorize(stream.Context(), v1.Control_ServePublicReader_FullMethodName, q)
	if err != nil {
		return err
	}
	select {
	case c.watches <- struct{}{}:
		defer func() { <-c.watches }()
	default:
		return full
	}
	caller := func(ctx context.Context) context.Context {
		ctx = context.WithValue(ctx, callerKey{}, g.caller)
		return context.WithValue(ctx, roleKey{}, g.role)
	}
	startup, stop := context.WithDeadline(caller(stream.Context()), g.deadline)
	until, err := c.readerWindow(startup, q)
	stop()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(stream.Context(), until)
	defer cancel()
	// A shorter stream deadline also limits the lifetime of the browser link.
	until, _ = ctx.Deadline()
	go func() {
		select {
		case <-c.halt:
			cancel()
		case <-ctx.Done():
		}
	}()
	announce := func(url string, port uint32) error {
		r := &v1.PublicReaderReady{RequestId: q.Header.RequestId, Generation: q.Generation, ExpiresMs: until.UnixMilli(), Url: url, LoopbackPort: port}
		if checkPublicReader(q, r) != nil || ctx.Err() != nil {
			return unavailable
		}
		return stream.Send(r)
	}
	query := func(job context.Context, route, input string) (string, error) {
		var kind v1.InvokeRequest_Route
		switch route {
		case "search":
			kind = v1.InvokeRequest_ROUTE_SEARCH
		case "document":
			kind = v1.InvokeRequest_ROUTE_DOCUMENT
		default:
			return "", paper.ErrInput
		}
		req := &v1.QueryPublicRequest{Header: &v1.Header{Major: rpc.Major, Profile: q.Header.Profile, RequestId: rand.Text()}, Generation: q.Generation, Uri: q.Uri, ActivationSha256: q.Activation, Route: kind, Payload: []byte(input)}
		if ctx.Err() != nil {
			return "", unavailable
		}
		job, finish := context.WithDeadline(caller(job), until)
		defer finish()
		detach := context.AfterFunc(ctx, finish)
		defer detach()
		r, err := c.QueryPublic(job, req)
		switch status.Code(err) {
		case codes.NotFound:
			return "", paper.ErrMissing
		case codes.ResourceExhausted:
			return "", paper.ErrBusy
		case codes.OK:
			return string(r.Reply), nil
		}
		return "", unavailable
	}
	if q.TorOffline {
		err = gateway.ServeOfflineTor(ctx, query, announce)
	} else {
		err = gateway.Serve(ctx, query, func(url string) error { return announce(url, 0) })
	}
	if err != nil && ctx.Err() == nil {
		return unavailable
	}
	return nil
}
