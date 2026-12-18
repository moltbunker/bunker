package api

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

func TestProviderControlAuth(t *testing.T) {
	const method = v1.Control_ProviderControl_FullMethodName
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	for _, role := range []string{"desktop", "lifecycle", "cli"} {
		for _, action := range []string{"check", "read", "save"} {
			allowed := role == "cli" || (role == "desktop" && action == "read") || (role == "lifecycle" && action != "read")
			for _, scenario := range []string{"enabled", "disabled", "stale", "modified"} {
				f.server.providerControl = scenario != "disabled"
				q := &v1.ProviderControlRequest{Header: f.header(), Generation: f.server.generation, Action: action}
				if action == "save" {
					q.Preset, q.Revision = "paused", strings.Repeat("a", 64)
				}
				if scenario == "stale" {
					q.Generation--
				}
				f.sign(t, role, method, q)
				if scenario == "modified" {
					q.Header.RequestId = "another"
				}
				_, err := f.server.authorize(f.ctx, method, q)
				if (err == nil) != (allowed && scenario == "enabled") {
					t.Fatal(role, action, scenario, err)
				}
				if _, err := f.server.authorize(f.ctx, method, q); err != denied {
					t.Fatal("replayed provider proof")
				}
			}
		}
	}
}

func TestProviderControlGuard(t *testing.T) {
	c, f := activityControl(t)
	ctx := context.WithValue(f.ctx, roleKey{}, "lifecycle")
	q := &v1.ProviderControlRequest{Header: f.header(), Action: "check", Generation: f.server.generation}
	calls := 0
	c.cfg.ProviderControl = func(ctx context.Context, req *v1.ProviderControlRequest) (*v1.ProviderControlReply, error) {
		calls++
		return &v1.ProviderControlReply{State: "passed", StorageBytes: 29083}, nil
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if r, err := c.ProviderControl(cancelled, q); r != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled call accepted")
	}
	if r, err := c.ProviderControl(context.WithValue(ctx, roleKey{}, "desktop"), q); r != nil || err != denied {
		t.Fatal("read-only diagnostic")
	}
	q.Generation--
	if r, err := c.ProviderControl(ctx, q); r != nil || err != denied {
		t.Fatal("stale call")
	}
	q.Generation++
	if calls != 0 {
		t.Fatal("unreviewed call reached handler")
	}
	if r, err := c.ProviderControl(ctx, q); err != nil || r.RequestId != q.Header.RequestId || r.Generation != q.Generation || r.StorageBytes != 29083 || calls != 1 {
		t.Fatal("valid diagnostic denied", err)
	}
	c.cfg.ProviderControl = func(ctx context.Context, req *v1.ProviderControlRequest) (*v1.ProviderControlReply, error) {
		return &v1.ProviderControlReply{State: "passed", StorageBytes: 1}, nil
	}
	if r, err := c.ProviderControl(ctx, q); r != nil || err != unavailable {
		t.Fatal("invalid diagnostic escaped")
	}
}
