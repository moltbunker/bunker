package workload

import (
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

func proposal(network string, id AgentID, author policy.Key, i BuildIntent) ([]byte, error) {
	if !records.ValidNetwork(network) || id == (AgentID{}) || !records.ValidIssuer(author[:]) ||
		!records.ValidIssuer(i.Owner[:]) || !records.ValidIssuer(i.Audience[:]) ||
		i.Owner == i.Audience || author == i.Owner || author == i.Audience ||
		i.ID == (policy.Digest{}) || i.Resource == (policy.Digest{}) || i.Destination == (policy.Digest{}) ||
		i.Generation == 0 || i.Head == (policy.Digest{}) || i.Grant == (policy.Digest{}) {
		return nil, ErrScope
	}
	return records.Canonical(buildProposal{"bunker/build-proposal", 1, network, id, author, i})
}

// ProposeBuild authenticates one build request. It cannot authorize the
// build, sign a different kind of record or approve a release.
func (a *Agent) ProposeBuild(i BuildIntent) ([]byte, error) {
	if a == nil || a.state == nil {
		return nil, ErrLocked
	}
	s := a.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signing == nil {
		return nil, ErrLocked
	}
	payload, err := proposal(s.record.Network, s.record.Agent, s.record.Issuer, i)
	if err != nil {
		return nil, err
	}
	return records.Seal(s.signing, payload)
}

// VerifyBuild requires an independently authenticated agent and the exact
// intent reconstructed by the receiving node. No envelope field is trusted.
func VerifyBuild(raw []byte, network string, id AgentID, author policy.Key, i BuildIntent) error {
	if len(raw) > 1024 {
		return ErrScope
	}
	payload, err := proposal(network, id, author, i)
	if err != nil {
		return err
	}
	return records.Verify(raw, author[:], payload)
}
