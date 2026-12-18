//go:build darwin || linux

package routing

import (
	"crypto/sha256"
	"time"

	"bunker.local/node/internal/identity/peer"
)

// VerifyRecordedConflict replays a local exclusion at its original clock
// bound. Only the copy used for historical verification changes. Current
// eligibility must always use the reader's live grant.
func (g Grant) VerifyRecordedConflict(ordinal uint32, pair Conflict, at time.Time, skew time.Duration) error {
	if skew < 0 || skew > 24*time.Hour || skew%time.Millisecond != 0 ||
		(g.standby != Member{}) != (skew > 0) {
		return ErrInvalid
	}
	g.skew = skew
	return g.VerifyConflict(ordinal, pair, at)
}

// VerifyConflict checks the provider's one-proposal-per-lease rule for one
// active member of this grant. A watcher has no signing or voting authority.
// Both acceptances must bind the full slot. Only one must be the acceptance
// pinned at launch, since the contradiction can occur later.
func (g Grant) VerifyConflict(ordinal uint32, pair Conflict, now time.Time) error {
	members := g.Members()
	if ordinal == 0 || ordinal > uint32(len(members)) {
		return ErrInvalid
	}
	member := members[ordinal-1]
	if g.Check(member, now) != nil {
		return ErrInvalid
	}

	var proposals [2][32]byte
	pinned := false
	for i, claim := range pair {
		ack, err := peer.VerifyLease(member.Slot, claim.Proposal, claim.Receipt, now.Add(-g.skew))
		if err != nil {
			return ErrInvalid
		}
		if sha256.Sum256(claim.Receipt) == member.Receipt && ack.AcceptedMS <= g.issuedMS {
			pinned = true
		}
		proposals[i] = ack.ProposalHash
	}
	if !pinned || proposals[0] == proposals[1] {
		return ErrInvalid
	}
	return nil
}
