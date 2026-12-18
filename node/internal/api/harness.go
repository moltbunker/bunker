package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ErrHarnessAuth is returned only when the daemon could not authenticate
// the actor before a request was sent. A lost action reply remains uncertain.
var ErrHarnessAuth = status.Error(codes.Unauthenticated, "coding-agent challenge unavailable")

// HarnessConfig is supplied by the packaged node. The launcher cannot
// choose the journal root or answer a consent prompt.
type HarnessConfig struct {
	Root    string
	Consent func(context.Context, string) bool
}

func (c *control) RunHarness(ctx context.Context, q *v1.HarnessRequest) (*v1.HarnessReply, error) {
	actor, _ := ctx.Value(roleKey{}).(string)
	if !harnessRole(actor) || rpc.CheckRequest(q) != nil || q.Header.Profile != c.auth.profile {
		return nil, denied
	}
	cfg := c.cfg.Harness
	if cfg == nil || cfg.Consent == nil || !filepath.IsAbs(cfg.Root) || cfg.Root == "/" || filepath.Clean(cfg.Root) != cfg.Root {
		return nil, status.Error(codes.Unimplemented, "coding agent unavailable")
	}
	req, err := rpc.HarnessInput(q)
	if err != nil {
		return nil, denied
	}
	r := c.runHarness(ctx, actor, req)
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	out := &v1.HarnessReply{
		RequestId: q.Header.RequestId, Operation: r.Operation, OperationId: r.ID, State: r.State, Phase: r.Phase, Reason: r.Reason,
		Languages: r.Languages, Scope: r.Scope, Language: r.Language, Route: r.Route, Expires: r.Expires, Observed: r.Observed,
		Reply: r.Reply, Running: r.Running, Active: r.Active, Attempts: uint32(r.Attempts),
	}
	if r.Serving != nil {
		n := uint32(*r.Serving)
		out.Serving = &n
	}
	for _, field := range []struct {
		pin string
		to  *[]byte
	}{
		{r.Component, &out.Component}, {r.Receipt, &out.Receipt}, {r.Source, &out.Source}, {r.Release, &out.Release},
		{r.Activation, &out.Activation}, {r.Provider, &out.Provider}, {r.ReplyHash, &out.ReplyHash},
	} {
		if field.pin != "" {
			*field.to, err = hex.DecodeString(field.pin)
			if err != nil || len(*field.to) != 32 {
				return nil, denied
			}
		}
	}
	if checkHarnessReply(q, out) != nil {
		return nil, denied
	}
	return out, nil
}

func checkHarnessReply(q *v1.HarnessRequest, r *v1.HarnessReply) error {
	if q == nil || rpc.CheckHarnessReply(r) != nil || r.RequestId != q.Header.GetRequestId() ||
		q.Operation != r.Operation || q.OperationId != r.OperationId ||
		len(q.Component) > 0 && len(r.Component) > 0 && !bytes.Equal(q.Component, r.Component) ||
		len(q.Release) > 0 && len(r.Release) > 0 && !bytes.Equal(q.Release, r.Release) {
		return denied
	}
	if r.State != "succeeded" {
		return nil
	}
	if r.Reason != "" {
		return denied
	}
	if q.Operation == "capabilities" {
		return nil
	}
	if r.Attempts != 2 || len(r.Component) == 0 || len(r.Receipt) == 0 || len(r.Source) == 0 || r.Route == "" || r.Language == "" {
		return denied
	}
	switch q.Operation {
	case "build":
		source := sha256.Sum256([]byte(q.Source))
		if r.Phase != "built" || r.Reply == nil || *r.Reply != q.GetExpected() || r.Language != q.Language || r.Route != q.Route || !bytes.Equal(r.Source, source[:]) {
			return denied
		}
	case "test":
		if r.Phase != "test" || r.Reply == nil {
			return denied
		}
	case "deploy", "resume":
		if r.Phase != "serving" || !r.GetActive() || !r.GetRunning() || r.GetServing() != 3 {
			return denied
		}
		fallthrough
	case "query":
		if r.Reply == nil || len(r.Provider) == 0 || len(r.Release) == 0 || len(r.Activation) == 0 {
			return denied
		}
	case "stop":
		if r.Phase != "stopped" || len(r.Release) == 0 {
			return denied
		}
	}
	return nil
}
