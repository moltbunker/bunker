package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/storage"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestInspectLaunchScopeAndExpiry(t *testing.T) {
	f := authSetup(t)
	db, err := storage.Open(f.ctx, privateEndpoint(t).dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := f.server.keys["cli"]
	pin := sha256.Sum256(key[:])
	caller := "cli-" + hex.EncodeToString(pin[:])
	intent, err := db.BeginIntent(f.ctx, caller, "deploy", [32]byte{1}, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	c := &control{cfg: Config{State: db, RequesterDeployment: intent.ID}, auth: f.server, commits: make(chan struct{}, 1)}
	inspect := func(role string) (*v1.Deployment, error) {
		t.Helper()
		req := &v1.InspectRequest{Header: f.header(), DeploymentId: intent.ID}
		const method = v1.Control_Inspect_FullMethodName
		f.sign(t, role, method, req)
		grant, err := f.server.authorize(f.ctx, method, req)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.WithValue(f.ctx, callerKey{}, grant.caller)
		return c.Inspect(context.WithValue(ctx, roleKey{}, grant.role), req)
	}
	base, err := inspect("cli")
	if err != nil || base.ReleaseSha256 != nil || base.Ready != 0 || base.Phase != "pending" {
		t.Fatal("unexpected baseline", err)
	}
	var evidence LaunchStatus
	var callbackErr error
	var calls int
	c.cfg.InspectLaunch = func(ctx context.Context, principal, deployment string) (LaunchStatus, error) {
		calls++
		if principal != caller || deployment != intent.ID || ctx.Value(roleKey{}) != "cli" {
			t.Fatal("invalid inspection scope")
		}
		return evidence, callbackErr
	}
	if got, err := inspect("desktop"); got != nil || status.Code(err) != codes.NotFound || calls != 0 {
		t.Fatal("desktop saw requester status", err)
	}
	c.cfg.RequesterDeployment = "dep-" + strings.Repeat("0", 32)
	if got, err := inspect("cli"); err != nil || !proto.Equal(got, base) || calls != 0 {
		t.Fatal("callback crossed deployments", err)
	}
	c.cfg.RequesterDeployment = intent.ID
	if got, err := inspect("cli"); err != nil || !proto.Equal(got, base) || calls != 1 {
		t.Fatal("empty inspection changed intent", err)
	}

	evidence = LaunchStatus{Release: [32]byte{2}, Selection: [32]byte{3}, Activation: [32]byte{4}, Ready: 2, Retained: 2, ValidUntilMS: f.clock.Now().UnixMilli() + 15000}
	got, err := inspect("cli")
	if err != nil || got.Ready != 2 || got.RetainedRemote != 2 || got.ValidUntilMs != evidence.ValidUntilMS ||
		got.ApprovalSha256 != nil || !bytes.Equal(got.SelectionSha256, evidence.Selection[:]) ||
		!bytes.Equal(got.ReleaseSha256, evidence.Release[:]) || !bytes.Equal(got.ActivationSha256, evidence.Activation[:]) {
		t.Fatal("incorrect preparation", err)
	}

	evidence.Approval = [32]byte{5}
	f.clock.Advance(15 * time.Second)
	got, err = inspect("cli")
	if err != nil || got.Ready != 0 || got.RetainedRemote != 0 || got.ValidUntilMs != 0 ||
		!bytes.Equal(got.ApprovalSha256, evidence.Approval[:]) || got.Phase != base.Phase || got.Revision != base.Revision {
		t.Fatal("expired proof exposed or lost decision", err)
	}
	// Deploy shares the wire type but never calls the inspection extension.
	ctx := context.WithValue(f.ctx, callerKey{}, caller)
	deploy, err := c.Deploy(ctx, &v1.DeployRequest{Header: &v1.Header{RequestId: "deploy"}, PlanSha256: intent.Digest[:], ApprovalId: strings.Repeat("a", 64)})
	if err != nil || !proto.Equal(deploy, base) || calls != 3 {
		t.Fatal("deploy attached launch status", err)
	}

	callbackErr = errors.New("private reason")
	if got, err := inspect("cli"); got != nil || err != unavailable {
		t.Fatal("exposed failed lookup", err)
	}
	callbackErr = nil
	evidence.Selection = [32]byte{}
	if got, err := inspect("cli"); got != nil || err != unavailable {
		t.Fatal("accepted missing selection", err)
	}
	evidence.Selection = [32]byte{3}
	evidence.ValidUntilMS = f.clock.Now().UnixMilli() + 15001
	if got, err := inspect("cli"); got != nil || err != unavailable {
		t.Fatal("accepted excessive proof window", err)
	}
	evidence.ValidUntilMS--
	c.cfg.InspectLaunch = func(ctx context.Context, principal, deployment string) (LaunchStatus, error) {
		if _, err := db.CancelIntent(ctx, principal, deployment); err != nil {
			t.Fatal(err)
		}
		return evidence, nil
	}
	got, err = inspect("cli")
	if err != nil || got.Phase != "cancelled" || got.ReleaseSha256 != nil || got.Ready != 0 {
		t.Fatal("cancellation lost during inspection", err)
	}
	c.cfg.InspectLaunch = func(context.Context, string, string) (LaunchStatus, error) {
		t.Fatal("queried a cancelled launch")
		return LaunchStatus{}, nil
	}
	if again, err := inspect("cli"); err != nil || !proto.Equal(again, got) {
		t.Fatal("changed cancelled intent", err)
	}
}

func TestInspectLaunchClientScope(t *testing.T) {
	const deployment = "dep-0123456789abcdef0123456789abcdef"
	for _, role := range []string{"cli", "desktop"} {
		client, f := snapshotClient(t, role)
		invoke := func(ctx context.Context, path string, req, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
			_, err := f.server.authorize(ctx, path, req.(rpc.ControlRequest))
			return err
		}
		for _, test := range []string{"intent", "prepared", "stale", "wrong-id", "malformed", "deploy"} {
			reply := &v1.Deployment{DeploymentId: deployment, PlanSha256: bytes.Repeat([]byte{1}, 32), Revision: 4, Phase: "pending"}
			var req rpc.ControlRequest = &v1.InspectRequest{Header: f.header(), DeploymentId: deployment}
			path := v1.Control_Inspect_FullMethodName
			if test != "intent" {
				reply.ReleaseSha256 = bytes.Repeat([]byte{2}, 32)
				reply.SelectionSha256 = bytes.Repeat([]byte{3}, 32)
				reply.ActivationSha256 = bytes.Repeat([]byte{4}, 32)
			}
			switch test {
			case "stale":
				reply.Ready, reply.RetainedRemote, reply.ValidUntilMs = 3, 2, time.Now().UnixMilli()
			case "wrong-id":
				reply.DeploymentId = "dep-" + strings.Repeat("1", 32)
			case "malformed":
				reply.SelectionSha256 = nil
			case "deploy":
				if role != "cli" {
					continue
				}
				req = &v1.DeployRequest{Header: f.header(), PlanSha256: reply.PlanSha256}
				path = v1.Control_Deploy_FullMethodName
			}
			err := client.unary(f.ctx, path, req, reply, nil, invoke)
			if test == "intent" || role == "cli" && (test == "prepared" || test == "stale") {
				if err != nil || reply.ValidUntilMs != 0 || reply.Ready != 0 || reply.RetainedRemote != 0 || reply.DeploymentId != deployment {
					t.Fatal(test, "incorrect result", err)
				}
			} else if err != denied || proto.Size(reply) != 0 {
				t.Fatal(test, "exposed invalid reply", err)
			}
		}
	}
}
