package policy_test

import (
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/testkit"
)

func TestPrivateInboxGrant(t *testing.T) {
	f := scenario(t)
	b := &f.head.Bindings[0]
	b.Scope.Binding = "owner-inbox"
	b.Scope.Operation = policy.Transition
	b.Scope.Class = policy.OwnerPrivate
	b.MaxDepth = 0
	b.Phases = policy.Invocation
	for _, change := range []func(*policy.Binding){
		func(b *policy.Binding) { b.Phases |= policy.Dispatch },
		func(b *policy.Binding) { b.Phases |= policy.Admission },
		func(b *policy.Binding) { b.MaxDepth++ },
		func(b *policy.Binding) { b.Scope.Operation = policy.StartService },
		func(b *policy.Binding) { b.Scope.Binding = "other" },
		func(b *policy.Binding) { b.Scope.Class = policy.Public },
	} {
		saved := *b
		change(b)
		if _, err := policy.New(f.anchor(t), f.head, seal(t, f.owner, f.head), f.clock); err == nil {
			t.Fatal("widened mailbox permission")
		}
		*b = saved
	}
	auth := testkit.NewTransition(t, id(), func(string, policy.Key, policy.Key) policy.Scope { return b.Scope })
	pin := auth.Evaluator.Anchor()
	req := policy.Request{Network: pin.Network, Audience: pin.Audience, Principal: auth.Sender, Generation: pin.Generation, Phase: policy.Invocation, Scope: b.Scope, Usage: auth.Limits}
	if err := auth.Evaluator.Check(t.Context(), req, auth.Grants); !errors.Is(err, policy.ErrStale) {
		t.Fatal("missing deadline", err)
	}
	req.InboxExpires = auth.Clock.Now().Unix() + 1
	if err := auth.Evaluator.Check(t.Context(), req, auth.Grants); err != nil {
		t.Fatal(err)
	}
	auth.Clock.Advance(time.Second)
	if err := auth.Evaluator.Check(t.Context(), req, auth.Grants); !errors.Is(err, policy.ErrStale) {
		t.Fatal("message expired while grant active", err)
	}
}
