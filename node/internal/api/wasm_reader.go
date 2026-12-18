package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"google.golang.org/protobuf/proto"
)

// The same deterministic signed request, including its one-use challenge,
// binds both endpoints to the exact operation, public input and pins.
func readerRequestDigest(q *v1.WasmReaderRequest) []byte {
	encoded, err := (proto.MarshalOptions{Deterministic: true}).Marshal(q)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(encoded)
	return sum[:]
}

func (c *control) ReadWasm(ctx context.Context, q *v1.WasmReaderRequest) (*v1.WasmReaderReply, error) {
	if c.cfg.WasmReader == nil || ctx.Value(roleKey{}) != "cli" || rpc.CheckRequest(q) != nil || q.Header.Profile != c.auth.profile {
		return nil, denied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out, err := c.cfg.WasmReader(ctx, q)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, denied
	}
	out.RequestId, out.Generation = q.Header.RequestId, c.auth.generation
	out.RequestSha256 = readerRequestDigest(q)
	if checkWasmReaderReply(q, out, c.auth.generation) != nil {
		return nil, denied
	}
	return out, nil
}

func checkWasmReaderReply(q *v1.WasmReaderRequest, r *v1.WasmReaderReply, generation uint64) error {
	if rpc.CheckRequest(q) != nil || rpc.CheckWasmReaderReply(r) != nil || r.RequestId != q.Header.RequestId || r.Generation != generation ||
		!bytes.Equal(r.RequestSha256, readerRequestDigest(q)) || !bytes.Equal(r.Release, q.Release) ||
		(q.Action == "prepare") != (len(r.Evidence) > 0) || q.Action == "query" && (!bytes.Equal(r.Activation, q.Activation) || q.Slot != 0 && r.Slot != q.Slot) {
		return denied
	}
	// A well-formed response from another signed release or another slot
	// must not be presented as this request's result.
	now := time.Now()
	release, err := wasmapp.VerifyRelease(q.SignedRelease, [32]byte(q.Owner), [32]byte(q.Release), now)
	if err != nil {
		return denied
	}
	if q.Action == "prepare" {
		if release.VerifyEvidence(q.SignedRelease, r.Evidence, [32]byte(r.Activation), now) != nil {
			return denied
		}
		return nil
	}
	_, limit := release.Limits()
	if uint32(len(r.Reply)) > limit || !slices.Contains(release.Routes, q.Route) ||
		release.VerifyActivation(q.SignedActivation, [32]byte(q.Activation), now) != nil {
		return denied
	}
	provider := [32]byte(r.Provider)
	if provider != release.Providers[r.Slot-1] {
		spare, ok := release.SpareFor(uint64(r.Slot))
		if !ok || spare.Key != provider {
			return denied
		}
	}
	return nil
}
