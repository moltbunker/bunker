package api

import (
	"context"
	"crypto/rand"
	"testing"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

func TestRecoveryKitScope(t *testing.T) {
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	const method = v1.Control_RecoveryKit_FullMethodName
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		for _, scenario := range []string{"valid", "stale", "modified", "changed device"} {
			q := &v1.RecoveryKitRequest{Header: f.header(), Generation: f.server.generation, Action: v1.RecoveryKitRequest_ACTION_MAKE, TerminalDevice: 1}
			if scenario == "stale" {
				q.Generation--
			}
			f.sign(t, role, method, q)
			if scenario == "modified" {
				q.Action = v1.RecoveryKitRequest_ACTION_RESTORE
			}
			if scenario == "changed device" {
				q.TerminalDevice++
			}
			if _, err := f.server.authorize(f.ctx, method, q); (err == nil) != (role == "cli" && scenario == "valid") {
				t.Fatal("wrong recovery scope", role, scenario, err)
			}
			if _, err := f.server.authorize(f.ctx, method, q); err == nil {
				t.Fatal("replayed recovery proof")
			}
		}
	}
	c := &control{auth: f.server, cfg: Config{Agents: newFakeAgents(), OwnerService: &testOwner{}}}
	ctx := context.WithValue(f.ctx, roleKey{}, "cli")
	valid := func() *v1.RecoveryKitRequest {
		return &v1.RecoveryKitRequest{Header: f.header(), Generation: f.server.generation, Action: v1.RecoveryKitRequest_ACTION_CHECK, TerminalDevice: 1}
	}
	if _, err := c.RecoveryKit(ctx, valid()); err == nil {
		t.Fatal("used unsupported owner service")
	}
	for _, change := range []func(*v1.RecoveryKitRequest){
		func(q *v1.RecoveryKitRequest) { q.TerminalDevice = 0 },
		func(q *v1.RecoveryKitRequest) { q.TerminalDevice = ^uint32(0) },
		func(q *v1.RecoveryKitRequest) { q.Selection = "/dev/ttys001" },
		func(q *v1.RecoveryKitRequest) { q.Selection = "owner.vault" },
		func(q *v1.RecoveryKitRequest) { q.Action = 0 },
		func(q *v1.RecoveryKitRequest) { q.Action = 15 },
		func(q *v1.RecoveryKitRequest) { q.Generation = 0 },
		func(q *v1.RecoveryKitRequest) { q.ProtoReflect().SetUnknown([]byte{96, 1}) },
	} {
		q := valid()
		change(q)
		if rpc.CheckRequest(q) == nil {
			t.Fatal("invalid recovery request passed")
		}
	}
}
