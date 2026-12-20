package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestDeploymentTerms(t *testing.T) {
	f := authSetup(t)
	c := &control{auth: f.server, cfg: Config{Agents: &fakeAgents{}}}
	for _, tt := range []struct {
		scope, tier            string
		days, minutes, seconds uint32
		memory                 uint64
	}{
		{"deploy", "", 0, 0, 30 * 86400, 512 << 20},
		{"deploy", "performance", 366, 0, 366 * 86400, 4 << 30},
		{"deploy", "standard", 0, 1, 60, 1 << 30},
		{"deploy", "minimal", 0, 15, 900, 512 << 20},
		{"legacy", "", 0, 0, 3600, 512 << 20},
		{"legacy", "minimal", 0, 15, 900, 512 << 20},
		{"trial", "", 0, 0, 900, 512 << 20},
	} {
		q := &v1.DeploymentTermsRequest{Header: f.header(), Scope: tt.scope, Tier: tt.tier, Days: tt.days, Minutes: tt.minutes}
		r, err := c.GetDeploymentTerms(t.Context(), q)
		if err != nil || checkDeploymentTermsReply(q, r, c.auth.generation) != nil ||
			r.Seconds != tt.seconds || r.MemoryBytes != tt.memory {
			t.Fatalf("%+v: %v %v", tt, r, err)
		}
		for _, change := range []func(*v1.DeploymentTermsReply){
			func(v *v1.DeploymentTermsReply) { v.Generation++ },
			func(v *v1.DeploymentTermsReply) { v.RequestId += "x" },
			func(v *v1.DeploymentTermsReply) { v.Profile += "x" },
			func(v *v1.DeploymentTermsReply) { v.Scope = "other" },
			func(v *v1.DeploymentTermsReply) { v.Seconds += 60 },
			func(v *v1.DeploymentTermsReply) { v.MemoryBytes += 1 },
			func(v *v1.DeploymentTermsReply) { v.Tier = "unknown" },
		} {
			bad := proto.Clone(r).(*v1.DeploymentTermsReply)
			change(bad)
			if checkDeploymentTermsReply(q, bad, c.auth.generation) == nil {
				t.Fatal("accepted changed proposal", bad)
			}
		}
	}
	if seconds, memory := TrialDeploymentTerms(); seconds != 900 || memory != 512<<20 {
		t.Fatal("a delegated trial must match the desktop trial")
	}
	for _, q := range []*v1.DeploymentTermsRequest{
		{}, {Scope: "unknown"}, {Scope: "deploy", Days: 367}, {Scope: "deploy", Minutes: ^uint32(0)},
		{Scope: "deploy", Days: 1, Minutes: 1}, {Scope: "legacy", Minutes: 61}, {Scope: "legacy", Days: 1},
		{Scope: "trial", Minutes: 16}, {Scope: "trial", Days: 1}, {Scope: "trial", Tier: "standard"},
		{Scope: "deploy", Tier: "unknown"},
	} {
		q.Header = f.header()
		if rpc.CheckRequest(q) == nil {
			t.Fatal("accepted invalid request", q)
		}
	}
	q := &v1.DeploymentTermsRequest{Header: f.header(), Scope: "trial"}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.GetDeploymentTerms(cancelled, q); status.Code(err) != codes.Canceled {
		t.Fatal("cancelled", err)
	}
	c.draining = true
	if _, err := c.GetDeploymentTerms(t.Context(), q); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("draining", err)
	}
	c.cfg.Agents = nil
	if _, err := c.GetDeploymentTerms(t.Context(), q); status.Code(err) != codes.Unimplemented {
		t.Fatal("unsupported", err)
	}
}

func TestDeploymentTermsAccess(t *testing.T) {
	f := authSetup(t)
	var key secret
	rand.Read(key[:])
	f.server.keys["lifecycle"] = key
	for _, role := range []string{"cli", "lifecycle", "desktop"} {
		q := &v1.DeploymentTermsRequest{Header: f.header(), Scope: "trial"}
		const method = v1.Control_GetDeploymentTerms_FullMethodName
		f.sign(t, role, method, q)
		if _, err := f.server.authorize(f.ctx, method, q); (err == nil) != (role != "desktop") {
			t.Errorf("%s access %v", role, err)
		}
	}
}

type originalTerms struct{ *fakeAgents }

func (originalTerms) ExistingDeploymentDraft(context.Context, [32]byte, [32]byte) (uint32, uint64, []byte, error) {
	return 901, 513 << 20, []byte("public release"), nil
}

func TestDeploymentTermsPriceAndResume(t *testing.T) {
	f := authSetup(t)
	c := &control{auth: f.server, cfg: Config{Agents: originalTerms{newFakeAgents()}, LocalPaymentSponsored: true,
		LocalPricePerSlotWei: "100000000000000000000", LocalPayment: func(context.Context, *v1.LocalPaymentRequest) (*v1.LocalPaymentReply, error) {
			t.Fatal("a preview must never initiate a payment")
			return nil, nil
		}}}
	hash := sha256.Sum256([]byte("public release"))
	q := &v1.DeploymentTermsRequest{Header: f.header(), Scope: "existing", Agent: agentPin(1), Release: hash[:], IncludePayload: true}
	r, err := c.GetDeploymentTerms(t.Context(), q)
	if err != nil || !r.Sponsored || !r.LocalEvm || r.PricePerSlotWei != c.cfg.LocalPricePerSlotWei || string(r.ReleasePayload) != "public release" {
		t.Fatal("missing paid draft", err)
	}
	for _, change := range []func(*v1.DeploymentTermsReply){
		func(r *v1.DeploymentTermsReply) { r.LocalEvm = false },
		func(r *v1.DeploymentTermsReply) { r.PricePerSlotWei = "0" },
		func(r *v1.DeploymentTermsReply) { r.PricePerSlotWei = "01" },
		func(r *v1.DeploymentTermsReply) { r.ReleasePayload = nil },
		func(r *v1.DeploymentTermsReply) { r.ReleasePayload[0] ^= 1 },
	} {
		bad := proto.Clone(r).(*v1.DeploymentTermsReply)
		change(bad)
		if checkDeploymentTermsReply(q, bad, c.auth.generation) == nil {
			t.Fatal("accepted inconsistent draft or price")
		}
	}
	q.IncludePayload = false
	if checkDeploymentTermsReply(q, r, c.auth.generation) == nil {
		t.Fatal("unsolicited draft")
	}
	r, err = c.GetDeploymentTerms(t.Context(), q)
	if err != nil || len(r.ReleasePayload) > 0 || !r.LocalEvm {
		t.Fatal("existing terms without a payload")
	}
	q.Scope, q.Agent, q.Release, q.IncludePayload = "deploy", nil, nil, true
	if _, err := c.GetDeploymentTerms(t.Context(), q); err == nil {
		t.Fatal("draft on a new deployment")
	}
}

func (originalTerms) ExistingDeploymentTerms(context.Context, [32]byte, [32]byte) (uint32, uint64, error) {
	return 901, 513 << 20, nil
}

func TestDeploymentTermsExisting(t *testing.T) {
	f := authSetup(t)
	c := &control{auth: f.server, cfg: Config{Agents: originalTerms{newFakeAgents()}}}
	q := &v1.DeploymentTermsRequest{Header: f.header(), Scope: "existing", Agent: agentPin(1), Release: agentPin(4)}
	r, err := c.GetDeploymentTerms(t.Context(), q)
	if err != nil || checkDeploymentTermsReply(q, r, c.auth.generation) != nil || r.Seconds != 901 || r.MemoryBytes != 513<<20 || r.Tier != "" {
		t.Fatal("original terms", r, err)
	}
	r.Release[0] ^= 1
	if checkDeploymentTermsReply(q, r, c.auth.generation) == nil {
		t.Fatal("accepted a different release")
	}
	q.Minutes = 15
	if _, err := c.GetDeploymentTerms(t.Context(), q); err == nil {
		t.Fatal("accepted a changed runtime")
	}
	q.Minutes, q.Scope = 0, "trial"
	if _, err := c.GetDeploymentTerms(t.Context(), q); err == nil {
		t.Fatal("created a new trial when resuming")
	}
}
