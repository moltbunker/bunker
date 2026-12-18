package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Only an installed builder that can pin the compiler and return the inspected
// component in the same read can prepare a standalone public release.
type wasmReleaseInspector interface {
	InspectWasmRelease(context.Context, string) (receipt, component []byte, err error)
}

func (c *control) PrepareWasmRelease(ctx context.Context, q *v1.PrepareWasmReleaseRequest) (*v1.WasmReleaseDraft, error) {
	if rpc.CheckWasmReleaseRequest(q) != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid release")
	}
	b, err := c.builder()
	if err != nil {
		return nil, err
	}
	inspector, ok := b.(wasmReleaseInspector)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "release review unavailable")
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	raw, data, err := inspector.InspectWasmRelease(ctx, q.Directory)
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	refused := status.Error(codes.FailedPrecondition, "invalid release or build")
	if err != nil || len(data) == 0 || len(data) > artifacts.MaxSize {
		return nil, refused
	}
	now := time.Now()
	r, err := wasmReleaseFields(q, raw, now.Unix())
	if err != nil {
		return nil, refused
	}
	r.Size = uint32(len(data))
	for part := range slices.Chunk(data, artifacts.PieceSize(r.Size)) {
		r.Chunks = append(r.Chunks, sha256.Sum256(part))
	}
	payload, err := r.Payload(now)
	if err != nil || r.CheckContent(data) != nil {
		return nil, refused
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	return &v1.WasmReleaseDraft{RequestId: q.Header.RequestId, Payload: payload, ReceiptJson: raw}, nil
}

// These fields come entirely from the validated request and pinned receipt.
// Only the node has the inspected component bytes for the size and chunk list.
func wasmReleaseFields(q *v1.PrepareWasmReleaseRequest, raw []byte, issued int64) (wasmapp.Release, error) {
	b, err := wasmapp.ParseReceipt(raw)
	if err != nil || sha256.Sum256(raw) != [32]byte(q.Receipt) {
		return wasmapp.Release{}, wasmapp.ErrRecord
	}
	component, _ := wasmapp.Digest(b.Component)
	input, _ := wasmapp.Digest(b.Input)
	expected, _ := wasmapp.Digest(b.Expected)
	if component != [32]byte(q.Component) || input != sha256.Sum256(q.Probe) {
		return wasmapp.Release{}, wasmapp.ErrRecord
	}
	r := wasmapp.Release{
		Domain: "bunker/wasm-release", Network: "wasm", Version: 1,
		Owner: [32]byte(q.Owner), Agent: [32]byte(q.Agent), Generation: q.Generation,
		Component: component, Receipt: [32]byte(q.Receipt), Expected: expected,
		Routes: append([]string{b.Route}, q.AdditionalRoutes...), Probe: append([]byte{}, q.Probe...),
		Issued: issued, Expires: issued + int64(q.Seconds),
	}
	copy(r.Previous[:], q.Previous)
	for i, peer := range q.Providers {
		r.Providers[i], r.Endpoints[i] = [32]byte(peer.Key), peer.Endpoint
	}
	for _, peer := range q.Spares {
		r.Version = 2
		r.Spares = append(r.Spares, wasmapp.Spare{Slot: uint64(peer.Slot), Key: [32]byte(peer.Key), Endpoint: peer.Endpoint})
	}
	return r, nil
}

func checkWasmReleaseReply(q *v1.PrepareWasmReleaseRequest, draft *v1.WasmReleaseDraft) error {
	if rpc.CheckWasmReleaseRequest(q) != nil || rpc.CheckWasmReleaseDraft(draft) != nil || draft.RequestId != q.Header.RequestId {
		return denied
	}
	record, err := records.DecodeUnsigned[wasmapp.Release](draft.Payload)
	now := time.Now()
	if err != nil || record.Issued < now.Add(-challengeTTL).Unix() || record.Issued > now.Unix() {
		return denied
	}
	want, err := wasmReleaseFields(q, draft.ReceiptJson, record.Issued)
	if err != nil {
		return denied
	}
	want.Size, want.Chunks = record.Size, record.Chunks
	payload, err := want.Payload(now)
	if err != nil || !bytes.Equal(payload, draft.Payload) {
		return denied
	}
	return nil
}
