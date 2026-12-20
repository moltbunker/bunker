package workload

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

func workflowExample(t *testing.T) (*Agent, WorkflowCall) {
	t.Helper()
	agent, job := handles(t)
	owner, _ := handles(t)
	return agent, WorkflowCall{
		Domain: "bunker/workflow-call", Version: 1, Network: network, Owner: policy.Key(owner.Public()), Audience: policy.Key(job.Public()),
		Head: policy.Digest{1}, Operation: policy.Digest{2}, Destination: policy.Digest{3}, Grant: policy.Digest{4},
		Binding: "model-complete", Target: "model-1", Expires: 1, Input: "private prompt\nwith\ttabs", ReplyBytes: 16384, WallMS: 5000,
	}
}

func TestWorkflowScheduleVersion(t *testing.T) {
	agent, call := workflowExample(t)
	raw, err := records.Canonical(call)
	if err != nil || len(raw) == 0 || raw[0] != 0xb0 {
		t.Fatal("manual calls must retain their original 16-field map")
	}
	call.NotBefore, call.Expires = 20, 30
	if _, err := agent.ProposeWorkflow(call); !errors.Is(err, ErrScope) {
		t.Fatal("manual version accepted a timer")
	}
	call.Version = 2
	signed, err := agent.ProposeWorkflow(call)
	if err != nil {
		t.Fatal(err)
	}
	got, err := records.OpenTyped[WorkflowCall](signed, agent.Public())
	if err != nil || got != call {
		t.Fatal("lost signed delivery time")
	}
	for _, invalid := range []int64{-1, 0, 30, 31} {
		call.NotBefore = invalid
		if _, err := agent.ProposeWorkflow(call); !errors.Is(err, ErrScope) {
			t.Fatal("signed invalid timer")
		}
	}
}

func TestWorkflowCallSignature(t *testing.T) {
	agent, q := workflowExample(t)
	for _, binding := range []string{"model-complete", "email-send", "repository-read"} {
		call := q
		call.Binding = binding
		call.Target = strings.Repeat("a", 63)
		if binding == "repository-read" {
			call.Input = "HEAD"
		} else if binding == "email-send" {
			call.Input = strings.Repeat("é", 8192)
		}
		raw, err := agent.ProposeWorkflow(call)
		if err != nil {
			t.Fatal(err)
		}
		got, err := records.OpenTyped[WorkflowCall](raw, agent.Public())
		if err != nil || got != call {
			t.Fatal("signed call mismatch", err)
		}
		if VerifyRecord(raw, agent.Public(), network, agentID, agent.Recipient()) == nil {
			t.Fatal("call used as key binding")
		}
		got.Grant[0] ^= 1
		changed, err := records.Canonical(got)
		if err != nil || records.Verify(raw, agent.Public(), changed) == nil {
			t.Fatal("signature failed to bind grant")
		}
		if _, err := records.OpenTyped[WorkflowCall](raw, q.Owner[:]); err == nil {
			t.Fatal("wrong issuer accepted")
		}
	}
	if fmt.Sprintf("%v %#v %s", q, q, slog.AnyValue(q).Resolve().String()) != strings.TrimSpace(strings.Repeat("[workflow call redacted] ", 3)) {
		t.Fatal("workflow diagnostics not redacted")
	}
}

func TestWorkflowCallRejectsInvalidScope(t *testing.T) {
	agent, q := workflowExample(t)
	deny := func(bad WorkflowCall) {
		t.Helper()
		if raw, err := agent.ProposeWorkflow(bad); !errors.Is(err, ErrScope) || raw != nil {
			t.Fatal("signed out-of-scope request", err)
		}
	}
	for i, change := range []func(*WorkflowCall){
		func(x *WorkflowCall) { x.Domain = "bunker/workflow-approval" },
		func(x *WorkflowCall) { x.Version++ },
		func(x *WorkflowCall) { x.Network = "bad network" },
		func(x *WorkflowCall) { x.Owner = policy.Key{} },
		func(x *WorkflowCall) { x.Audience = policy.Key{} },
		func(x *WorkflowCall) { x.Owner = x.Audience },
		func(x *WorkflowCall) { x.Head = policy.Digest{} },
		func(x *WorkflowCall) { x.Operation = policy.Digest{} },
		func(x *WorkflowCall) { x.Grant = policy.Digest{} },
		func(x *WorkflowCall) { x.Destination = policy.Digest{} },
		func(x *WorkflowCall) { x.Expires = 0 },
		func(x *WorkflowCall) { x.Expires = -1 },
		func(x *WorkflowCall) { x.Binding = "repository-write" },
		func(x *WorkflowCall) { x.Binding = "repository-read"; x.Input = "HEAD~1" },
		func(x *WorkflowCall) { x.AmountMicrounits = 1 },
		func(x *WorkflowCall) { x.ReplyBytes = 0 },
		func(x *WorkflowCall) { x.ReplyBytes++ },
		func(x *WorkflowCall) { x.WallMS = 0 },
		func(x *WorkflowCall) { x.WallMS++ },
	} {
		bad := q
		change(&bad)
		if bad.Valid() {
			t.Fatal("accepted invalid field", i)
		}
		deny(bad)
	}
	for _, input := range []string{"", " \n\t", "https://example.invalid", "text\x00", "line\rbreak", "bidi\u202e", "\xff", strings.Repeat("é", 8192) + "a"} {
		bad := q
		bad.Input = input
		deny(bad)
	}
	for _, target := range []string{"", "mail@example.invalid", "repo/other", "1model", "Upper", strings.Repeat("x", 64)} {
		bad := q
		bad.Target = target
		deny(bad)
	}
	other := q
	other.Network = "another-network"
	deny(other)
	other = q
	other.Owner = policy.Key(agent.Public())
	deny(other)
	other = q
	other.Audience = policy.Key(agent.Public())
	deny(other)
}

func TestWorkflowCallClose(t *testing.T) {
	agent, q := workflowExample(t)
	alias := *agent
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			raw, err := alias.ProposeWorkflow(q)
			if errors.Is(err, ErrLocked) && raw == nil {
				return
			}
			got, verifyErr := records.OpenTyped[WorkflowCall](raw, agent.Public())
			if err != nil || verifyErr != nil || got != q {
				t.Error("invalid concurrent signature", err, verifyErr)
			}
		})
	}
	if err := agent.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	for _, a := range []*Agent{nil, {}, agent, &alias} {
		if raw, err := a.ProposeWorkflow(q); !errors.Is(err, ErrLocked) || raw != nil {
			t.Fatal("signed after close", err)
		}
	}
}
