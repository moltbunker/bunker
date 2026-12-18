package main

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"time"

	"bunker.local/node/internal/discovery"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/wasmapp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type readerTransport interface {
	FetchWasmReady(context.Context, p2p.Contact, [32]byte) ([]byte, error)
	QueryWasm(context.Context, p2p.Contact, p2p.WasmRequest) ([]byte, error)
	Close() error
}

type readerStart func(context.Context, *peer.Identity, p2p.Config) (readerTransport, error)

func startReaderTransport(ctx context.Context, id *peer.Identity, cfg p2p.Config) (readerTransport, error) {
	return p2p.Start(ctx, id, cfg)
}

// Meeting list adoption is the only persistent operation on the reader.
// Equal or older signed lists keep the verified high-water mark.
func readerMeeting(dir, network string, q *v1.WasmReaderRequest) (discovery.Meeting, error) {
	kept, err := storage.KeptMeeting(dir)
	if err != nil {
		return discovery.Meeting{}, err
	}
	if len(q.MeetingPoints) == 0 {
		return discovery.OpenMeeting(kept, network, q.MeetingIssuer)
	}
	next, current, err := discovery.AdoptMeeting(kept, q.MeetingPoints, network, q.MeetingIssuer)
	if errors.Is(err, discovery.ErrMeetingStale) {
		return discovery.OpenMeeting(kept, network, q.MeetingIssuer)
	}
	if err != nil {
		return discovery.Meeting{}, err
	}
	if !bytes.Equal(next, kept) {
		if err := storage.KeepMeeting(dir, next); err != nil {
			return discovery.Meeting{}, err
		}
	}
	return current, nil
}

// readWasmAsPeer runs while the daemon holds the reader's exclusive lock.
// Verification and the stopped-profile check precede any outbound contact.
func readWasmAsPeer(ctx context.Context, dir string, q *v1.WasmReaderRequest, start readerStart) (out *v1.WasmReaderReply, result error) {
	refused := status.Error(codes.InvalidArgument, "reader or signed release refused")
	if rpc.CheckRequest(q) != nil {
		return nil, refused
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	owner, digest := [32]byte(q.Owner), [32]byte(q.Release)
	r, err := wasmapp.VerifyRelease(q.SignedRelease, owner, digest, time.Now())
	if err != nil {
		return nil, refused
	}
	prepare := q.Action == "prepare"
	budget := 34 * time.Second
	request := p2p.WasmRequest{Release: digest, Route: q.Route, Input: q.Input, Approval: q.SignedActivation}
	if !prepare {
		request.Activation = [32]byte(q.Activation)
		if !slices.Contains(r.Routes, q.Route) || r.VerifyActivation(request.Approval, request.Activation, time.Now()) != nil {
			return nil, refused
		}
		budget += time.Duration(len(r.Spares)) * 10 * time.Second
	}
	if len(q.MeetingIssuer) > 0 {
		budget += 20 * time.Second
	}
	deadline := time.Now().Add(budget)
	if end := time.Unix(r.Expires, 0); end.Before(deadline) {
		deadline = end
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	id, err := peer.LoadExisting(dir)
	if err != nil {
		return nil, refused
	}
	defer func() {
		if id.Close() != nil {
			out, result = nil, status.Error(codes.Internal, "reader close failed")
		}
	}()
	pub := [32]byte(id.Public())
	if pub == owner || slices.Contains(r.Providers[:], pub) || storage.CheckStoppedPeer(ctx, dir, pub) != nil {
		return nil, refused
	}
	cfg := p2p.Config{Enabled: true, Network: r.Network, OutboundOnly: true}
	if q.Network {
		cfg.Reach = loopback.Network
	}
	for _, k := range r.Providers {
		cfg.Invited = append(cfg.Invited, k[:])
	}
	for _, spare := range r.Spares {
		if spare.Key == pub {
			return nil, refused
		}
		if !prepare {
			cfg.Invited = append(cfg.Invited, spare.Key[:])
		}
	}
	if len(q.MeetingIssuer) > 0 {
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		points, err := readerMeeting(dir, r.Network, q)
		if err != nil {
			return nil, status.Error(codes.FailedPrecondition, "meeting list refused")
		}
		cfg.Points = points.Contacts()
	}
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	host, err := start(ctx, id, cfg)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "reader transport unavailable")
	}
	defer func() {
		if host.Close() != nil {
			out, result = nil, status.Error(codes.Internal, "reader transport close failed")
		}
	}()
	var claims [3][]byte
	for i, provider := range r.Providers {
		slot := uint32(i + 1)
		if q.Slot != 0 && q.Slot != slot {
			continue
		}
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		remote := p2p.Contact{PublicKey: provider[:], Addrs: []string{r.Endpoints[i]}}
		if prepare {
			claims[i], err = host.FetchWasmReady(ctx, remote, digest)
			if err != nil {
				return nil, status.Error(codes.NotFound, "provider readiness unavailable")
			}
			continue
		}
		if r.VerifyActivation(request.Approval, request.Activation, time.Now()) != nil {
			return nil, refused
		}
		reply, err := host.QueryWasm(ctx, remote, request)
		if err != nil {
			spare, ok := r.SpareFor(uint64(slot))
			if !ok {
				continue
			}
			if ctx.Err() != nil || r.VerifyActivation(request.Approval, request.Activation, time.Now()) != nil {
				return nil, refused
			}
			provider = spare.Key
			remote = p2p.Contact{PublicKey: provider[:], Addrs: []string{spare.Endpoint}}
			reply, err = host.QueryWasm(ctx, remote, request)
			if err != nil {
				continue
			}
		}
		if ctx.Err() != nil || r.VerifyActivation(request.Approval, request.Activation, time.Now()) != nil {
			return nil, refused
		}
		return &v1.WasmReaderReply{Release: digest[:], Activation: request.Activation[:], Provider: provider[:], Slot: slot, Reply: reply}, nil
	}
	if !prepare {
		return nil, status.Error(codes.NotFound, "no authorized WASM replica answered")
	}
	packet, act, err := r.Prepare(q.SignedRelease, claims, time.Now())
	if err != nil || ctx.Err() != nil {
		return nil, refused
	}
	return &v1.WasmReaderReply{Release: digest[:], Activation: act[:], Evidence: packet}, nil
}
