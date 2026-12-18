package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"sync"
	"unicode"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const maxInvocationIDs = 65536

var (
	invocationToken     = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
	duplicateInvocation = status.Error(codes.AlreadyExists, "operation ID already used")
	missingInvocation   = status.Error(codes.NotFound, "invocation is not active")
)

type invocation struct {
	cancel   context.CancelFunc
	done     chan struct{}
	canceled bool
}

// Each book belongs to exactly one daemon generation. Retain only keyed
// identity hashes after completion. Never recycle a live or terminal ID in
// that generation. A delayed cancellation cannot target a later invocation.
type invocationBook struct {
	mu      sync.Mutex
	entries map[[32]byte]*invocation
	active  int
	stopped bool
}

func invocationKey(caller, id string) [32]byte {
	return sha256.Sum256([]byte(caller + "\x00" + id))
}

func (b *invocationBook) begin(key [32]byte, cancel context.CancelFunc) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopped {
		return unavailable
	}
	if _, used := b.entries[key]; used {
		return duplicateInvocation
	}
	// Reserve a cancellation ID for every active operation, even at capacity.
	if len(b.entries)+b.active+2 > maxInvocationIDs {
		return full
	}
	if b.entries == nil {
		b.entries = make(map[[32]byte]*invocation)
	}
	b.entries[key] = &invocation{cancel: cancel, done: make(chan struct{})}
	b.active++
	return nil
}

func (b *invocationBook) finish(key [32]byte) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	op := b.entries[key]
	b.entries[key] = nil
	b.active--
	close(op.done)
	return op.canceled
}

func (b *invocationBook) cancel(ctx context.Context, id, target [32]byte) error {
	b.mu.Lock()
	if err := ctx.Err(); err != nil {
		b.mu.Unlock()
		return err
	}
	if b.stopped {
		b.mu.Unlock()
		return unavailable
	}
	if _, used := b.entries[id]; used {
		b.mu.Unlock()
		return duplicateInvocation
	}
	op := b.entries[target]
	if op == nil || op.canceled {
		// A delayed retry of a missing target must not cancel an operation
		// started after this request. Preserve room to cancel all live calls.
		if len(b.entries)+b.active >= maxInvocationIDs {
			b.mu.Unlock()
			return full
		}
		if b.entries == nil {
			b.entries = make(map[[32]byte]*invocation)
		}
		b.entries[id] = nil
		b.mu.Unlock()
		return missingInvocation
	}
	op.canceled = true
	b.entries[id] = nil
	b.mu.Unlock()
	op.cancel()
	select {
	case <-op.done:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *invocationBook) stop() {
	b.mu.Lock()
	b.stopped = true
	var pending []context.CancelFunc
	for _, op := range b.entries {
		if op != nil {
			op.canceled = true
			pending = append(pending, op.cancel)
		}
	}
	b.mu.Unlock()
	for _, cancel := range pending {
		cancel()
	}
}

func (c *control) invocationCaller(ctx context.Context, req rpc.ControlRequest, generation uint64, enabled bool) (string, error) {
	caller, _ := ctx.Value(callerKey{}).(string)
	if ctx.Value(roleKey{}) != "cli" || caller == "" {
		return "", denied
	}
	if rpc.CheckRequest(req) != nil || generation == 0 {
		return "", invalid
	}
	if generation != c.auth.generation || !enabled {
		return "", unavailable
	}
	return caller, ctx.Err()
}

func invocationRoute(route v1.InvokeRequest_Route) string {
	switch route {
	case v1.InvokeRequest_ROUTE_SEARCH:
		return "search"
	case v1.InvokeRequest_ROUTE_DOCUMENT:
		return "document"
	default:
		return ""
	}
}

// Both operations share one request-ID namespace per principal and boot.
// Cancellation targets an ID and never selects a transport or a worker.
func (c *control) runInvocation(ctx context.Context, caller, id, route string, query func(context.Context) ([]byte, error)) ([]byte, error) {
	key := invocationKey(caller, id)
	job, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := c.invocations.begin(key, cancel); err != nil {
		return nil, err
	}
	reply, err := query(job)
	if c.invocations.finish(key) {
		return nil, status.Error(codes.Canceled, "invocation canceled")
	}
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(err, paper.ErrInput):
		return nil, invalid
	case errors.Is(err, paper.ErrBusy):
		return nil, full
	case route == "document" && err == paper.ErrMissing && reply == nil:
		return nil, status.Error(codes.NotFound, "document unavailable")
	case errors.Is(err, context.DeadlineExceeded):
		return nil, status.FromContextError(context.DeadlineExceeded).Err()
	case errors.Is(err, context.Canceled):
		return nil, status.FromContextError(context.Canceled).Err()
	case err != nil || !paper.ValidReply(route, reply):
		return nil, unavailable
	}
	return bytes.Clone(reply), nil
}

func (c *control) Invoke(ctx context.Context, req *v1.InvokeRequest) (*v1.InvokeResponse, error) {
	caller, err := c.invocationCaller(ctx, req, req.GetGeneration(), c.cfg.Paper != nil)
	if err != nil {
		return nil, err
	}
	return c.invokePaper(ctx, caller, req)
}

func (a *auth) mayQueryLocalPaper(role string) bool {
	return role == "desktop" && a.desktopPaper
}

func validLocalPaperInput(req *v1.InvokeRequest) bool {
	payload := req.GetPayload()
	return len(payload) > 0 && len(payload) <= 256 && bytes.IndexFunc(payload, unicode.IsControl) < 0 &&
		paper.ValidInput(invocationRoute(req.GetRoute()), payload)
}

// QueryLocalPaper is a distinct, signed desktop method. Never delegate to a
// peer reader if this boot lacks its local service. Discard replies on drain.
func (c *control) QueryLocalPaper(ctx context.Context, req *v1.InvokeRequest) (*v1.InvokeResponse, error) {
	caller, _ := ctx.Value(callerKey{}).(string)
	role, _ := ctx.Value(roleKey{}).(string)
	if caller == "" || !c.auth.mayQueryLocalPaper(role) {
		return nil, denied
	}
	if rpc.CheckRequest(req) != nil || req.Header.Profile != c.auth.profile || req.Generation == 0 || !validLocalPaperInput(req) {
		return nil, invalid
	}
	if req.Generation != c.auth.generation || c.cfg.Paper == nil || !c.cfg.DesktopPaper {
		return nil, unavailable
	}
	if err := c.snapshotAvailable(ctx); err != nil {
		return nil, err
	}
	out, err := c.invokePaper(ctx, caller, req)
	if stopped := c.snapshotAvailable(ctx); stopped != nil {
		return nil, stopped
	}
	return out, err
}

func (c *control) invokePaper(ctx context.Context, caller string, req *v1.InvokeRequest) (*v1.InvokeResponse, error) {
	route := invocationRoute(req.Route)
	if !paper.ValidInput(route, req.Payload) {
		return nil, invalid
	}
	reply, err := c.runInvocation(ctx, caller, req.Header.RequestId, route, func(job context.Context) ([]byte, error) {
		return c.cfg.Paper.Query(job, route, req.Payload)
	})
	if err != nil {
		return nil, err
	}
	digest, _ := hex.DecodeString(paper.ComponentSHA256)
	return &v1.InvokeResponse{RequestId: req.Header.RequestId, Generation: req.Generation, ComponentSha256: digest, Reply: reply}, nil
}

func (c *control) CancelInvocation(ctx context.Context, req *v1.CancelInvocationRequest) (*v1.Acknowledgement, error) {
	caller, err := c.invocationCaller(ctx, req, req.GetGeneration(), c.cfg.Paper != nil || c.cfg.PublicReader != nil || c.cfg.Workflow != nil)
	if err != nil {
		return nil, err
	}
	if !invocationToken.MatchString(req.InvocationId) || req.InvocationId == req.Header.RequestId {
		return nil, invalid
	}
	if err := c.invocations.cancel(ctx, invocationKey(caller, req.Header.RequestId), invocationKey(caller, req.InvocationId)); err != nil {
		return nil, err
	}
	return &v1.Acknowledgement{RequestId: req.Header.RequestId}, nil
}
