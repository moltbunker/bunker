package workload

import (
	"errors"
	"testing"

	"bunker.local/node/internal/policy"
)

func TestBuildIntent(t *testing.T) {
	agent, job := handles(t)
	owner, _ := handles(t)
	author := policy.Key(agent.Public())
	i := BuildIntent{ID: input, Resource: result, Destination: policy.Digest{3}, Head: policy.Digest{4}, Generation: 1, Owner: policy.Key(owner.Public()), Audience: policy.Key(job.Public()), Grant: policy.Digest{5}}
	sig, err := agent.ProposeBuild(i)
	if err != nil || VerifyBuild(sig, network, agentID, author, i) != nil {
		t.Fatal("signed proposal", err)
	}
	binding, err := agent.SignRecord()
	if err != nil {
		t.Fatal(err)
	}
	if VerifyBuild(binding, network, agentID, author, i) == nil || VerifyRecord(sig, author[:], network, agentID, agent.Recipient()) == nil ||
		VerifyBuild(sig, "other", agentID, author, i) == nil || VerifyBuild(make([]byte, 1025), network, agentID, author, i) == nil {
		t.Fatal("wrong record type, length or network")
	}
	for _, change := range []func(*BuildIntent){
		func(p *BuildIntent) { p.ID[0] ^= 1 }, func(p *BuildIntent) { p.Resource[0] ^= 1 },
		func(p *BuildIntent) { p.Destination[0] ^= 1 }, func(p *BuildIntent) { p.Head[0] ^= 1 },
		func(p *BuildIntent) { p.Generation++ }, func(p *BuildIntent) { p.Owner = author },
		func(p *BuildIntent) { p.Audience = author }, func(p *BuildIntent) { p.Grant[0] ^= 1 },
	} {
		changed := i
		change(&changed)
		if VerifyBuild(sig, network, agentID, author, changed) == nil {
			t.Fatal("changed proposal accepted")
		}
	}
	if _, err := agent.ProposeBuild(BuildIntent{}); !errors.Is(err, ErrScope) {
		t.Fatal(err)
	}
	alias := *agent
	if err := agent.Close(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []*Agent{nil, {}, &alias} {
		if raw, err := a.ProposeBuild(i); !errors.Is(err, ErrLocked) || raw != nil {
			t.Fatal("closed author signed")
		}
	}
}
