package api

import (
	"context"
	"os"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type recoveryPeer struct {
	pid             int
	started, micros uint64
}

// Optional on top of the existing native owner service. Only the independent
// authority reads and writes the verified terminal. Its reply is public.
type recoveryService interface {
	Recover(context.Context, *v1.RecoveryKitRequest, *os.File) ([32]byte, error)
}

func (c *control) RecoveryKit(ctx context.Context, req *v1.RecoveryKitRequest) (*v1.OwnerReply, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := osPeer(ctx)
	if err != nil || ctx.Value(roleKey{}) != "cli" || rpc.CheckRequest(req) != nil || req.Generation != c.auth.generation || req.Header.Profile != c.auth.profile {
		return nil, denied
	}
	if _, err := c.ownerHost(); err != nil {
		return nil, err
	}
	s, ok := c.cfg.OwnerService.(recoveryService)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "this node has no terminal signer")
	}
	term, err := p.recovery.open(req.TerminalDevice)
	if err != nil {
		return nil, denied
	}
	defer term.Close()
	// A long prompt must not continue after loss of the foreground process
	// group, a replaced stdin, process exit, node shutdown or cancellation.
	ctx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.halt:
				cancel()
				return
			case <-ticker.C:
				if !p.recovery.matches(term, req.TerminalDevice) {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-stopped }()
	key, err := s.Recover(ctx, req, term)
	if err != nil || ctx.Err() != nil {
		return nil, ownerError(ctx, err)
	}
	if !records.ValidIssuer(key[:]) || !p.recovery.matches(term, req.TerminalDevice) {
		return nil, unavailable
	}
	return &v1.OwnerReply{RequestId: req.Header.RequestId, Owner: key[:]}, nil
}
