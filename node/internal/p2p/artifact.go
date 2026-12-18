//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const (
	maxArtifactChunk = 16 << 10
	// Enough transfers for the largest object, 64 MiB.
	maxArtifactChunks = 4096
	// Request: nonce, release digest, big-endian uint32 index, FIN.
	// Reply: exact request, big-endian uint16 length, chunk, FIN.
	chunkRequestSize = 32 + 32 + 4
	chunkHeaderSize  = chunkRequestSize + 2
)

func (h *Host) artifactProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/artifact-chunk/1.0.0")
}

func (h *Host) serveArtifact(pid protocol.ID, rw io.ReadWriteCloser) error {
	s, ok := rw.(network.Stream)
	if !ok || pid != h.artifactProtocol() || h.artifacts == nil || h.ctx.Err() != nil {
		return ErrDenied
	}
	if allowed, _ := h.gate.InterceptUpgraded(s.Conn()); !allowed {
		return ErrDenied
	}
	requester, err := s.Conn().RemotePublicKey().Raw()
	if err != nil || len(requester) != ed25519.PublicKeySize {
		return ErrDenied
	}
	// The address counts only where this host dialed it. A connection that
	// a meeting point carries says nothing about the peer's listener, like
	// one the peer opened.
	var dialed string
	if through, _ := h.gate.route(s.Conn().RemoteMultiaddr()); !through && s.Conn().Stat().Direction == network.DirOutbound {
		dialed = s.Conn().RemoteMultiaddr().String()
	}
	if !h.artifacts.AllowsRecipient(requester, dialed) {
		return ErrDenied
	}
	ctx, cancel := context.WithDeadline(h.ctx, s.Stat().Opened.Add(probeTimeout))
	defer cancel()
	req, err := io.ReadAll(io.LimitReader(s, chunkRequestSize+1))
	if err != nil || len(req) != chunkRequestSize || [32]byte(req[:32]) == [32]byte{} {
		return ErrDenied
	}
	release := [32]byte(req[32:64])
	index := binary.BigEndian.Uint32(req[64:])
	if release == [32]byte{} || index >= maxArtifactChunks || ctx.Err() != nil {
		return ErrDenied
	}
	chunk, err := h.artifacts.Chunk(ctx, bytes.Clone(requester), release, index)
	if err != nil || len(chunk) == 0 || len(chunk) > maxArtifactChunk || ctx.Err() != nil {
		return ErrDenied
	}
	reply := make([]byte, chunkHeaderSize+len(chunk))
	copy(reply, req)
	binary.BigEndian.PutUint16(reply[chunkRequestSize:], uint16(len(chunk)))
	copy(reply[chunkHeaderSize:], chunk)
	return put(s, reply)
}

// FetchChunk obtains untrusted bytes from an invited peer at one of its exact
// listener addresses, or through a listed meeting point where this host has
// some. Verify the signed release's expected size and digest before
// persisting or using the returned bytes.
func (h *Host) FetchChunk(ctx context.Context, remote Contact, release [32]byte, index uint32) ([]byte, error) {
	return h.fetchChunk(ctx, remote, false, release, index)
}

// FetchChunkOnInbound uses only an already authenticated connection initiated
// by this invited peer, e.g. when it requested a lease over TCP. Its ephemeral
// source port establishes no listener reachability. This method never dials.
// The caller must apply the same content verification as for FetchChunk.
func (h *Host) FetchChunkOnInbound(ctx context.Context, remote ed25519.PublicKey, release [32]byte, index uint32) ([]byte, error) {
	return h.fetchChunk(ctx, Contact{PublicKey: remote}, true, release, index)
}

func (h *Host) openInboundArtifact(ctx context.Context, remote ed25519.PublicKey) (network.Stream, func() bool, error) {
	id, err := peerID(remote)
	if err != nil || h.gate.peers[id] == nil {
		return nil, nil, ErrDenied
	}
	for _, c := range h.transport.Network().ConnsToPeer(id) {
		if c.IsClosed() || c.RemotePeer() != id || c.Stat().Direction != network.DirInbound {
			continue
		}
		if allowed, _ := h.gate.InterceptUpgraded(c); allowed {
			return negotiateStream(ctx, c, h.artifactProtocol())
		}
	}
	return nil, nil, ErrDenied
}

func (h *Host) fetchChunk(parent context.Context, remote Contact, inbound bool, release [32]byte, index uint32) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if h == nil || h.transport == nil || h.ctx.Err() != nil {
		return nil, ErrDisabled
	}
	if release == [32]byte{} || index >= maxArtifactChunks {
		return nil, ErrDenied
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return nil, ErrBusy
	}
	ctx, cancel := context.WithTimeout(parent, probeTimeout)
	defer cancel()
	stopHost := context.AfterFunc(h.ctx, cancel)
	defer stopHost()

	var req [chunkRequestSize]byte
	if _, err := rand.Read(req[:32]); err != nil || [32]byte(req[:32]) == [32]byte{} {
		return nil, ErrDenied
	}
	copy(req[32:], release[:])
	binary.BigEndian.PutUint32(req[64:], index)

	var s network.Stream
	var stop func() bool
	var err error
	if inbound {
		s, stop, err = h.openInboundArtifact(ctx, remote.PublicKey)
	} else {
		s, stop, err = h.openWide(ctx, remote, h.artifactProtocol())
	}
	if err != nil {
		return nil, probeError(ctx, err)
	}
	defer stop()
	if put(s, req[:]) != nil || s.CloseWrite() != nil {
		_ = s.Reset()
		return nil, probeError(ctx, ErrDenied)
	}
	reply, err := io.ReadAll(io.LimitReader(s, chunkHeaderSize+maxArtifactChunk+1))
	size := len(reply) - chunkHeaderSize
	if err != nil || size <= 0 || size > maxArtifactChunk ||
		!bytes.Equal(reply[:chunkRequestSize], req[:]) ||
		int(binary.BigEndian.Uint16(reply[chunkRequestSize:])) != size {
		_ = s.Reset()
		return nil, probeError(ctx, ErrDenied)
	}
	_ = s.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.ctx.Err() != nil {
		return nil, ErrDisabled
	}
	return reply[chunkHeaderSize:], nil
}
