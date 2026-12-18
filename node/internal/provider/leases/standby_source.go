//go:build darwin || linux

package leases

import (
	"bytes"
	"context"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
)

var _ p2p.ArtifactSource = (*Serving)(nil)

// Only the two remote replicas that span the handover can opt in to
// supplying the standby. Binding a listener grants no transfer authority.
func (s *Serving) MatchesSource(network string, id *peer.Identity) bool {
	return network == "research" && s.MatchesPaper(network, id) &&
		s.manager.config.Advertiser.Mode() == provider.ProviderOnly &&
		(s.slot.Slot == 2 || s.slot.Slot == 3) && s.slot.Provider != s.slot.Requester
}

// D initiates the connection to one of the source's signed listeners.
// Authenticate the requester key. Its ephemeral port is not a listener pin.
// Chunk independently checks the active lease, release and traffic budget.
func (s *Serving) AllowsRecipient(key []byte, dialed string) bool {
	return dialed == "" && s.standbyRecipient(key) != nil
}

func (s *Serving) standbyRecipient(key []byte) *activePaper {
	if s == nil || s.manager == nil || len(key) != 32 ||
		!s.MatchesSource(s.slot.Network, s.manager.config.Identity) {
		return nil
	}
	a := s.current.Load()
	if a == nil || a.requester != nil || a.transfer == nil || !a.transfer.checked.Load() ||
		a.member.Slot != s.slot || a.transfer.slot != s.slot || a.transfer.manager != s.manager {
		return nil
	}
	members := a.grant.Members()
	if len(members) != 4 || !bytes.Equal(key, members[3].Slot.Provider[:]) ||
		a.grant.CheckPrefetch(a.member, members[3], s.manager.config.Now()) != nil {
		return nil
	}
	return a
}

// Chunk exposes only the retained public component to the scheduled
// standby. Charge the worst case once, including on a later read failure.
func (s *Serving) Chunk(parent context.Context, requester []byte, digest [32]byte, index uint32) ([]byte, error) {
	if err := parent.Err(); err != nil {
		return nil, err
	}
	a := s.standbyRecipient(requester)
	if a == nil || digest != s.slot.Release {
		return nil, ErrDenied
	}
	t := a.transfer
	v := t.release
	size, err := v.ChunkSize(index)
	if err != nil {
		return nil, ErrDenied
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	stop := context.AfterFunc(s.manager.life, cancel)
	defer stop()
	if err := a.check(ctx, chunkExchange); err != nil {
		return nil, err
	}
	if s.standbyRecipient(requester) != a {
		return nil, ErrDenied
	}
	data, err := t.store.Read(ctx, v.Component(), v.Size())
	if err != nil {
		return nil, err
	}
	start := index * artifacts.ChunkSize
	part := data[start : start+size]
	if err := v.CheckChunk(index, part); err != nil {
		return nil, err
	}
	if err := a.check(ctx, 0); err != nil {
		return nil, err
	}
	if s.standbyRecipient(requester) != a || ctx.Err() != nil {
		return nil, ErrDenied
	}
	return bytes.Clone(part), nil
}
