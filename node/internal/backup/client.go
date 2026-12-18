//go:build darwin || linux

package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"slices"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/recovery"
	"bunker.local/node/internal/storage"
)

func target(host *p2p.Host, remote p2p.Contact, h recovery.Hold) (p2p.Contact, error) {
	p, key := h.Agreement().Placement(), h.Provider()
	remote = p2p.Contact{PublicKey: bytes.Clone(remote.PublicKey), Addrs: slices.Clone(remote.Addrs)}
	if host == nil || host.NetworkID() != p.Network || !bytes.Equal(host.Contact().PublicKey, p.Requester[:]) ||
		!bytes.Equal(key[:], remote.PublicKey) || p2p.ValidateContact(remote) != nil {
		return p2p.Contact{}, recovery.ErrPlacement
	}
	return remote, nil
}

func request(h recovery.Hold, action p2p.BackupAction, offset int) p2p.BackupRequest {
	r := p2p.BackupRequest{Hold: h.ID(), Action: action, Offset: uint32(offset)}
	rand.Read(r.Challenge[:])
	return r
}

func Replicate(ctx context.Context, b *storage.Backup, host *p2p.Host, remote p2p.Contact, slot uint8) error {
	if b == nil {
		return recovery.ErrPlacement
	}
	return b.Replicate(ctx, slot, func(ctx context.Context, h recovery.Hold, raw []byte, challenge policy.Digest, check func(context.Context) error) ([]byte, []byte, error) {
		dst, err := target(host, remote, h)
		if err != nil {
			return nil, nil, err
		}
		for i := 0; i < len(raw); i += p2p.BackupChunkSize {
			r := request(h, p2p.BackupPut, i)
			r.Data = raw[i:min(len(raw), i+p2p.BackupChunkSize)]
			reply, err := host.ExchangeBackup(ctx, dst, r, check)
			if err != nil {
				return nil, nil, err
			}
			digest := sha256.Sum256(r.Data)
			if !bytes.Equal(reply, digest[:]) {
				return nil, nil, recovery.ErrPlacement
			}
		}
		readback, err := read(ctx, host, dst, h, check)
		if err != nil {
			return nil, nil, err
		}
		proof, err := host.ExchangeBackup(ctx, dst, p2p.BackupRequest{Hold: h.ID(), Action: p2p.BackupProve, Challenge: challenge}, check)
		return readback, proof, err
	})
}

// Fetch returns a pinned encrypted object. The owner separately verifies
// the signed head and recipient key before using recovery.Open.
func Fetch(ctx context.Context, host *p2p.Host, remote p2p.Contact, h recovery.Hold, clock func() time.Time) (recovery.Object, error) {
	dst, err := target(host, remote, h)
	if err != nil || clock == nil {
		return recovery.Object{}, recovery.ErrPlacement
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	last := clock().Unix()
	raw, err := read(ctx, host, dst, h, func(ctx context.Context) error {
		now := clock().Unix()
		if now < last || !h.Agreement().Active(now) {
			return recovery.ErrPlacement
		}
		last = now
		return ctx.Err()
	})
	if err != nil {
		return recovery.Object{}, err
	}
	return h.Agreement().Object(raw)
}

func read(ctx context.Context, host *p2p.Host, remote p2p.Contact, h recovery.Hold, check func(context.Context) error) ([]byte, error) {
	if err := check(ctx); err != nil {
		return nil, err
	}
	raw := make([]byte, 0, h.Agreement().Placement().Size)
	for len(raw) < cap(raw) {
		chunk, err := host.ExchangeBackup(ctx, remote, request(h, p2p.BackupRead, len(raw)), check)
		if err != nil {
			return nil, err
		}
		if len(chunk) != min(cap(raw)-len(raw), p2p.BackupChunkSize) {
			return nil, recovery.ErrPlacement
		}
		raw = append(raw, chunk...)
	}
	if _, err := h.Agreement().Object(raw); err != nil {
		return nil, err
	}
	return raw, check(ctx)
}
