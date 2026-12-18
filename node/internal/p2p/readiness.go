//go:build darwin || linux

package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/runtime/paper"
	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
)

type stageProbe uint8

const (
	readinessProbe stageProbe = iota + 1
	retentionProbe

	maxStageRequest = 4096
	stageTimeout    = 10 * time.Second
)

// One stream carries a raw 32-byte server nonce, a single canonical request
// and FIN, then one signed proof and FIN. The negotiated protocol selects
// the challenge domain, local service and expected signed record type.
type stageRequest struct {
	Server [32]byte   `cbor:"1,keyasint"`
	Client [32]byte   `cbor:"2,keyasint"`
	Probe  peer.Probe `cbor:"3,keyasint"`
}

var stageDecoder = func() cbor.DecMode {
	d, err := (cbor.DecOptions{
		DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden,
		TagsMd: cbor.TagsForbidden, MaxNestedLevels: 6, MaxArrayElements: 32, MaxMapPairs: 32,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
	}).DecMode()
	if err != nil {
		panic(err)
	}
	return d
}()

func (h *Host) readinessProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/paper-readiness/1.0.0")
}

func (h *Host) retentionProtocol() protocol.ID {
	return protocol.ID("/bunker/" + h.network + "/paper-retention/1.0.0")
}

func (kind stageProbe) allows(slot peer.LeaseSlot) bool {
	switch kind {
	case readinessProbe:
		return true
	case retentionProbe:
		return slot.Provider != slot.Requester && (slot.Slot == 2 || slot.Slot == 3) &&
			slot.StorageBytes >= peer.RetentionComponentSize
	default:
		return false
	}
}

func (kind stageProbe) responseLimit() int {
	switch kind {
	case readinessProbe:
		return peer.MaxReadinessBytes
	case retentionProbe:
		return peer.MaxRetentionBytes
	default:
		return 0
	}
}

func (kind stageProbe) verify(p peer.Probe, raw []byte) error {
	switch kind {
	case readinessProbe:
		_, err := peer.VerifyReadiness(p, raw, time.Now())
		return err
	case retentionProbe:
		return peer.VerifyRetention(p, raw, time.Now())
	default:
		return ErrDenied
	}
}

// Only the provider may emit either approved build. A requester must instead
// require the one exact digest and length named by its local release.
func (kind stageProbe) verifyOutgoing(p peer.Probe, raw []byte) error {
	err := kind.verify(p, raw)
	if kind != retentionProbe || err == nil {
		return err
	}
	compact, decodeErr := hex.DecodeString(paper.CompactSHA256)
	if decodeErr != nil || len(compact) != 32 {
		return ErrDenied
	}
	return peer.VerifyRetentionFor(p, raw, [32]byte(compact), paper.CompactBytes, time.Now())
}

// ReadinessEndpoint commits to the complete listener set, independently of
// which authenticated address is reached. A subset cannot prove this route.
func ReadinessEndpoint(network string, c Contact) ([32]byte, error) {
	if _, err := peerID(c.PublicKey); err != nil {
		return [32]byte{}, ErrDenied
	}
	digest, err := loopback.Commitment(network, c.PublicKey, c.Addrs)
	if err != nil {
		return [32]byte{}, ErrDenied
	}
	return digest, nil
}

func (kind stageProbe) challenge(server, client [32]byte) [32]byte {
	h := sha256.New()
	switch kind {
	case readinessProbe:
		h.Write([]byte("bunker/paper-readiness/challenge/v1\x00"))
	case retentionProbe:
		h.Write([]byte("bunker/paper-retention/challenge/v1\x00"))
	default:
		return [32]byte{}
	}
	h.Write(server[:])
	h.Write(client[:])
	return [32]byte(h.Sum(nil))
}

// Neither a valid challenge nor a slow worker extends the lease.
func stageContext(parent context.Context, start time.Time, endsMS int64) (context.Context, context.CancelFunc) {
	deadline := start.Add(stageTimeout)
	if end := time.UnixMilli(endsMS); end.Before(deadline) {
		deadline = end
	}
	return context.WithDeadline(parent, deadline)
}

func (kind stageProbe) request(p peer.Probe, server [32]byte) (stageRequest, error) {
	req := stageRequest{Server: server, Probe: p}
	if _, err := rand.Read(req.Client[:]); err != nil || server == [32]byte{} || req.Client == [32]byte{} || server == req.Client {
		return stageRequest{}, ErrDenied
	}
	req.Probe.Challenge = kind.challenge(server, req.Client)
	req.Probe.IssuedMS = time.Now().UnixMilli()
	return req, nil
}

func (h *Host) serveStageProbe(pid protocol.ID, rw io.ReadWriteCloser) error {
	var kind stageProbe
	switch {
	case pid == h.readinessProtocol() && h.readiness != nil:
		kind = readinessProbe
	case pid == h.retentionProtocol() && h.retention != nil:
		kind = retentionProbe
	default:
		return ErrDenied
	}
	s, ok := rw.(network.Stream)
	if !ok || h.ctx.Err() != nil {
		return ErrDenied
	}
	if allowed, _ := h.gate.InterceptUpgraded(s.Conn()); !allowed {
		return ErrDenied
	}
	requester, err := s.Conn().RemotePublicKey().Raw()
	if err != nil {
		return ErrDenied
	}
	// The initial three-second receive deadline still covers negotiation,
	// server challenge and the complete request including the client's FIN.
	var server [32]byte
	if _, err := rand.Read(server[:]); err != nil || server == [32]byte{} || put(s, server[:]) != nil {
		return ErrDenied
	}
	raw, err := io.ReadAll(io.LimitReader(s, maxStageRequest+1))
	var req stageRequest
	if err != nil || len(raw) == 0 || len(raw) > maxStageRequest || stageDecoder.Unmarshal(raw, &req) != nil {
		return ErrDenied
	}
	expected, err := records.Canonical(req)
	if err != nil || !bytes.Equal(raw, expected) || time.Since(s.Stat().Opened) >= probeTimeout {
		return ErrDenied
	}
	ctx, cancel := stageContext(h.ctx, s.Stat().Opened, req.Probe.Slot.EndsMS)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if s.SetDeadline(deadline) != nil {
		return ErrDenied
	}
	result, err := h.answerStageProbe(ctx, kind, requester, server, req)
	if err != nil {
		return err
	}
	return put(s, result)
}

func (h *Host) answerStageProbe(ctx context.Context, kind stageProbe, requester []byte, server [32]byte, req stageRequest) ([]byte, error) {
	p := req.Probe
	now := time.Now()
	age := now.Sub(time.UnixMilli(p.IssuedMS))
	if !kind.allows(p.Slot) || ctx.Err() != nil || h.ctx.Err() != nil || req.Server != server || server == [32]byte{} ||
		req.Client == [32]byte{} || req.Client == server || p.Challenge != kind.challenge(server, req.Client) ||
		!p.Slot.Valid() || p.Slot.Network != h.network || !bytes.Equal(p.Slot.Provider[:], h.contact.PublicKey) ||
		!bytes.Equal(p.Slot.Requester[:], requester) || p.Receipt == [32]byte{} || age < 0 || age >= probeTimeout ||
		p.IssuedMS < p.Slot.StartsMS || now.UnixMilli() >= p.Slot.EndsMS {
		return nil, ErrDenied
	}
	endpoint, err := ReadinessEndpoint(h.network, h.contact)
	if err != nil || endpoint != p.Endpoint {
		return nil, ErrDenied
	}
	var raw []byte
	switch kind {
	case readinessProbe:
		raw, err = h.readiness.ProbeReady(ctx, bytes.Clone(requester), p)
	case retentionProbe:
		raw, err = h.retention.ProbeRetention(ctx, bytes.Clone(requester), p)
	}
	if err != nil || len(raw) == 0 || len(raw) > kind.responseLimit() {
		return nil, ErrDenied
	}
	raw = bytes.Clone(raw)
	if kind.verifyOutgoing(p, raw) != nil || ctx.Err() != nil || h.ctx.Err() != nil {
		return nil, ErrDenied
	}
	return raw, nil
}

// ProbeReadiness takes an independently approved slot and previously verified
// lease receipt. Success authenticates one fresh provider claim. The caller
// still checks current authority and performs the separate activation step.
func (h *Host) ProbeReadiness(parent context.Context, remote Contact, slot peer.LeaseSlot, receipt []byte) (peer.Probe, []byte, error) {
	return h.probeStage(parent, readinessProbe, remote, slot, receipt, readinessProbe.verify)
}

// ProbeRetention requests a fresh, signed retention claim for a previously
// verified remote lease. Only slots 2 and 3 can count as remote copies.
func (h *Host) ProbeRetention(parent context.Context, remote Contact, slot peer.LeaseSlot, receipt []byte) (peer.Probe, []byte, error) {
	return h.probeStage(parent, retentionProbe, remote, slot, receipt, retentionProbe.verify)
}

// ProbeRetentionFor verifies a claim for a separately pinned release. The
// expectation is local only and never sent to the provider.
func (h *Host) ProbeRetentionFor(parent context.Context, remote Contact, slot peer.LeaseSlot, receipt []byte, component [32]byte, size uint32) (peer.Probe, []byte, error) {
	if err := parent.Err(); err != nil {
		return peer.Probe{}, nil, err
	}
	if !paper.QualifiedComponent(component, size) {
		return peer.Probe{}, nil, ErrDenied
	}
	return h.probeStage(parent, retentionProbe, remote, slot, receipt, func(p peer.Probe, raw []byte) error {
		return peer.VerifyRetentionFor(p, raw, component, size, time.Now())
	})
}

func (h *Host) probeStage(parent context.Context, kind stageProbe, remote Contact, slot peer.LeaseSlot, receipt []byte, verify func(peer.Probe, []byte) error) (peer.Probe, []byte, error) {
	var zero peer.Probe
	if err := parent.Err(); err != nil {
		return zero, nil, err
	}
	if h == nil || h.transport == nil || h.ctx.Err() != nil {
		return zero, nil, ErrDisabled
	}
	start := time.Now()
	now := start.UnixMilli()
	if !kind.allows(slot) || !h.advertiser.Mode().CanAuthor() || !slot.Valid() || slot.Network != h.network ||
		!bytes.Equal(h.contact.PublicKey, slot.Requester[:]) || !bytes.Equal(remote.PublicKey, slot.Provider[:]) ||
		now < slot.StartsMS || now >= slot.EndsMS || len(receipt) == 0 || len(receipt) > peer.MaxReceiptBytes {
		return zero, nil, ErrDenied
	}
	endpoint, err := ReadinessEndpoint(h.network, remote)
	if err != nil {
		return zero, nil, err
	}
	select {
	case h.calls <- struct{}{}:
		defer func() { <-h.calls }()
	default:
		return zero, nil, ErrBusy
	}
	ctx, cancel := stageContext(parent, start, slot.EndsMS)
	defer cancel()
	stopHost := context.AfterFunc(h.ctx, cancel)
	defer stopHost()
	p := peer.Probe{Slot: slot, Receipt: sha256.Sum256(receipt), Endpoint: endpoint}
	var raw []byte
	if slot.Requester == slot.Provider {
		if kind != readinessProbe || h.advertiser.Mode() != provider.Hybrid || h.readiness == nil {
			return zero, nil, ErrDenied
		}
		var server [32]byte
		if _, err := rand.Read(server[:]); err != nil {
			return zero, nil, ErrDenied
		}
		req, e := kind.request(p, server)
		if e != nil {
			return zero, nil, e
		}
		p = req.Probe
		raw, err = h.answerStageProbe(ctx, kind, h.contact.PublicKey, server, req)
	} else {
		p, raw, err = h.sendStageProbe(ctx, kind, remote, p)
	}
	if err != nil {
		return zero, nil, probeError(ctx, err)
	}
	if verify(p, raw) != nil {
		return zero, nil, ErrDenied
	}
	if err := ctx.Err(); err != nil {
		return zero, nil, err
	}
	if h.ctx.Err() != nil {
		return zero, nil, ErrDisabled
	}
	return p, raw, nil
}

func (h *Host) sendStageProbe(ctx context.Context, kind stageProbe, remote Contact, p peer.Probe) (peer.Probe, []byte, error) {
	var zero peer.Probe
	pid := h.readinessProtocol()
	if kind == retentionProbe {
		pid = h.retentionProtocol()
	}
	s, stop, err := h.openStream(ctx, remote, pid)
	if err != nil {
		return zero, nil, err
	}
	defer stop()
	complete := false
	defer func() {
		if complete {
			_ = s.Close()
		} else {
			_ = s.Reset()
		}
	}()
	deadline, _ := ctx.Deadline()
	initial := time.Now().Add(probeTimeout)
	if deadline.Before(initial) {
		initial = deadline
	}
	var server [32]byte
	if s.SetDeadline(initial) != nil {
		return zero, nil, ErrDenied
	}
	if _, err := io.ReadFull(s, server[:]); err != nil {
		return zero, nil, ErrDenied
	}
	req, err := kind.request(p, server)
	if err != nil {
		return zero, nil, err
	}
	body, err := records.Canonical(req)
	if err != nil || len(body) > maxStageRequest || put(s, body) != nil || s.CloseWrite() != nil || s.SetDeadline(deadline) != nil {
		return zero, nil, ErrDenied
	}
	limit := kind.responseLimit()
	raw, err := io.ReadAll(io.LimitReader(s, int64(limit)+1))
	if err != nil || len(raw) == 0 || len(raw) > limit {
		return zero, nil, ErrDenied
	}
	complete = true
	return req.Probe, raw, nil
}
