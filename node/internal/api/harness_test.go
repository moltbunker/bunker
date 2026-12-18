package api

import (
	"crypto/rand"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

func TestHarnessRoleScope(t *testing.T) {
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	for _, role := range []string{"codex", "claude-code"} {
		f.server.keys[role] = harnessKey(f.server.keys["cli"], role)
	}
	if f.server.keys["codex"] == f.server.keys["claude-code"] || f.server.keys["cli"] == f.server.keys["codex"] {
		t.Fatal("shared proof key")
	}
	const method = v1.Control_RunHarness_FullMethodName
	for _, role := range []string{"cli", "desktop", "lifecycle", "codex", "claude-code"} {
		q := &v1.HarnessRequest{Header: f.header(), Operation: "capabilities"}
		f.sign(t, role, method, q)
		g, err := f.server.authorize(f.ctx, method, q)
		want := role == "codex" || role == "claude-code"
		if (err == nil) != want || want && g.role != role {
			t.Errorf("incorrect role access %s", role)
		}
		if !want {
			continue
		}
		if _, err := f.server.authorize(f.ctx, method, q); err == nil {
			t.Fatal("replayed launcher proof")
		}
		calls := append(agentCalls(f.header),
			agentCall{v1.Control_Stop_FullMethodName, &v1.StopRequest{Header: f.header()}, false},
			agentCall{v1.Control_OpenOwner_FullMethodName, &v1.OpenOwnerRequest{Header: f.header(), Action: v1.OpenOwnerRequest_ACTION_SETUP}, false},
			agentCall{v1.Control_InspectBuild_FullMethodName, &v1.InspectBuildRequest{Header: f.header(), Directory: "/private/tmp/build"}, false},
			agentCall{v1.Control_GetStatus_FullMethodName, &v1.StatusRequest{Header: f.header()}, true},
		)
		for _, c := range calls {
			f.sign(t, role, c.method, c.msg)
			if _, err := f.server.authorize(f.ctx, c.method, c.msg); err == nil {
				t.Fatalf("%s reached %s", role, c.method)
			}
		}
	}
}
