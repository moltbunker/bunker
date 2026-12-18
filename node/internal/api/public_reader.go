package api

import (
	"bytes"
	"context"

	"bunker.local/node/internal/routing"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/runtime/paper"
)

// PublicReader resolves only a previously enrolled public application. The
// daemon owns all network, peer and owner pins. A caller supplies no address,
// invitation, fallback service or credential.
type PublicReader interface {
	Query(ctx context.Context, uri, route string, input []byte, activation [32]byte) ([]byte, error)
}

func (c *control) QueryPublic(ctx context.Context, req *v1.QueryPublicRequest) (*v1.QueryPublicResponse, error) {
	caller, err := c.invocationCaller(ctx, req, req.GetGeneration(), c.cfg.PublicReader != nil)
	if err != nil {
		return nil, err
	}
	route := invocationRoute(req.Route)
	_, release, err := routing.ParsePinned(req.Uri)
	if err != nil || len(req.ActivationSha256) != 32 || !paper.ValidInput(route, req.Payload) {
		return nil, invalid
	}
	activation := [32]byte(req.ActivationSha256)
	if activation == [32]byte{} || activation == release {
		return nil, invalid
	}
	// Track only admitted reads, through invocation cleanup. Unlike local
	// workers these have no scheduler reservation. Never hold the control
	// lock across the reader or an invocation book operation.
	admitted := false
	defer func() {
		if admitted {
			c.mu.Lock()
			c.publicReads--
			c.notifyLocked()
			c.mu.Unlock()
		}
	}()
	reply, err := c.runInvocation(ctx, caller, req.Header.RequestId, route, func(job context.Context) ([]byte, error) {
		c.mu.Lock()
		if c.draining {
			c.mu.Unlock()
			return nil, paper.ErrBusy
		}
		admitted = true
		c.publicReads++
		c.notifyLocked()
		c.mu.Unlock()
		if err := job.Err(); err != nil {
			return nil, err
		}
		return c.cfg.PublicReader.Query(job, req.Uri, route, bytes.Clone(req.Payload), activation)
	})
	if err != nil {
		return nil, err
	}
	return &v1.QueryPublicResponse{
		RequestId: req.Header.RequestId, Generation: req.Generation,
		ReleaseSha256: release[:], ActivationSha256: activation[:], Reply: reply,
	}, nil
}
