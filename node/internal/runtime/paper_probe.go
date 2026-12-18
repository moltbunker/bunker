package runtime

import (
	"context"

	"bunker.local/node/internal/release"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
)

// PaperProbe runs a single fixed public readiness query. Keep one per local
// installation to preserve its supervisor's quarantine across attempts.
type PaperProbe struct{ *paperRunner }

// NewPaperProbe takes only trusted local worker configuration. The executable
// and its isolation mechanisms are verified for every new process.
func NewPaperProbe(path string, pin [32]byte, scratch string, capacity *scheduler.Scheduler) *PaperProbe {
	return NewPaperReplica(path, pin, scratch, capacity).Probe()
}

// Check requires a separately approved lease and a previously validated
// artifact. The lease manager owns those checks, the earlier lease deadline,
// challenge consumption and rechecking durable authority on completion.
func (p *PaperProbe) Check(ctx context.Context, capacity *scheduler.Scheduler, v release.Verified, data []byte) ([]byte, error) {
	if p == nil {
		return nil, ErrInvocation
	}
	result, err := p.invoke(ctx, capacity, v, data, "search", []byte("search"))
	if err != nil {
		return nil, err
	}
	return probeReply(result)
}

func probeReply(result *wire.Result) ([]byte, error) {
	reply, err := paperReply("search", result)
	if err != nil {
		return nil, err
	}
	if string(reply) != "p002\np003" {
		return nil, ErrProtocol
	}
	return reply, nil
}

// CheckDocument complements CheckInstallation's fixed search. The operator
// must first validate the same pinned bytes. No external input, worker
// result or serving authority crosses this local diagnostic boundary.
func (p *PaperReplica) CheckDocument(ctx context.Context, capacity *scheduler.Scheduler, v release.Verified, data []byte) error {
	if p == nil || !v.CanStart() {
		return ErrInvocation
	}
	result, err := p.runner.invoke(ctx, capacity, v, data, "document", []byte("p002"))
	if err != nil {
		return err
	}
	reply, err := paperReply("document", result)
	if err != nil {
		return err
	}
	if string(reply) != "Encrypted search" {
		return ErrProtocol
	}
	return ctx.Err()
}
