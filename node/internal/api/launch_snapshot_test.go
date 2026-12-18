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
	"bunker.local/node/internal/testkit"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestLaunchSnapshotMethodScope(t *testing.T) {
	const method = v1.Control_GetLaunchSnapshot_FullMethodName
	f := authSetup(t)
	f.server.keys["lifecycle"] = secret{9}
	if capabilities("desktop") != 15 || capabilities("cli") != 511 || capabilities("lifecycle") != 384 || required(method) != 0 {
		t.Fatal("snapshot changed existing status scopes")
	}
	for _, role := range []string{"cli", "lifecycle", "desktop"} {
		req := &v1.LaunchSnapshotRequest{Header: f.header(), Generation: f.server.generation}
		f.sign(t, role, method, req)
		g, err := f.server.authorize(f.ctx, method, req)
		if role == "desktop" {
			if err != nil || g.role != role {
				t.Fatal("desktop proof rejected", err)
			}
		} else if status.Code(err) != codes.PermissionDenied {
			t.Fatal("wrong role accepted", err)
		}
		if _, err := f.server.authorize(f.ctx, method, req); err != denied {
			t.Fatal("replayed proof accepted", err)
		}
	}
	req := &v1.LaunchSnapshotRequest{Header: f.header(), Generation: f.server.generation}
	f.sign(t, "desktop", v1.Control_Inspect_FullMethodName, req)
	if _, err := f.server.authorize(f.ctx, method, req); err != denied {
		t.Fatal("ordinary inspection proof accepted")
	}
	f.sign(t, "desktop", method, req)
	req.Generation++
	if _, err := f.server.authorize(f.ctx, method, req); err != denied {
		t.Fatal("boot changed after signing")
	}
}

func TestLaunchSnapshotOnlyConfiguredPendingIntent(t *testing.T) {
	f := authSetup(t)
	f.clock = testkit.NewClock(time.Now())
	f.server.now = f.clock.Now
	db, err := storage.Open(f.ctx, privateEndpoint(t).dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	f.server.generation = db.Generation()
	key := f.server.keys["cli"]
	pin := sha256.Sum256(key[:])
	cli := "cli-" + hex.EncodeToString(pin[:])
	desktop := credentialCaller("desktop", f.server.keys["desktop"])
	intent, err := db.BeginIntent(f.ctx, cli, "deploy", [32]byte{1}, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	var evidence LaunchStatus
	var failure error
	var during func()
	inspect := func(ctx context.Context, principal, id string) (LaunchStatus, error) {
		calls++
		if principal != cli || id != intent.ID || ctx.Value(roleKey{}) != "desktop" || ctx.Value(callerKey{}) != desktop {
			t.Fatal("snapshot changed identity or selected a different deployment")
		}
		if during != nil {
			during()
		}
		return evidence, failure
	}
	c := &control{cfg: Config{State: db, RequesterDeployment: intent.ID, InspectLaunch: inspect}, auth: f.server, halt: make(chan struct{})}
	wantBoot := f.server.generation
	call := func(ctx context.Context, code codes.Code) *v1.LaunchSnapshot {
		t.Helper()
		const method = v1.Control_GetLaunchSnapshot_FullMethodName
		req := &v1.LaunchSnapshotRequest{Header: f.header(), Generation: wantBoot}
		f.sign(t, "desktop", method, req)
		got, err := c.unary(ctx, req, &grpc.UnaryServerInfo{FullMethod: method}, func(ctx context.Context, raw any) (any, error) {
			return c.GetLaunchSnapshot(ctx, raw.(*v1.LaunchSnapshotRequest))
		})
		reply, _ := got.(*v1.LaunchSnapshot)
		if status.Code(err) != code || (reply == nil) != (code != codes.OK) {
			t.Fatalf("snapshot returned wrong status, want %v, got %v", code, err)
		}
		if reply != nil && (reply.RequestId != req.Header.RequestId || reply.Generation != req.Generation || reply.Deployment.DeploymentId != intent.ID ||
			reply.Deployment.Phase != "pending" || reply.Deployment.Revision != intent.Revision || !bytes.Equal(reply.Deployment.PlanSha256, intent.Digest[:])) {
			t.Fatal("snapshot crossed requests, boots or intent scope")
		}
		return reply
	}
	call(f.ctx, codes.PermissionDenied)
	c.cfg.DesktopLaunch = true
	wantBoot++
	call(f.ctx, codes.FailedPrecondition)
	wantBoot--
	c.cfg.RequesterDeployment = ""
	call(f.ctx, codes.FailedPrecondition)
	c.cfg.RequesterDeployment = "dep-" + strings.Repeat("0", 32)
	call(f.ctx, codes.FailedPrecondition)
	c.cfg.RequesterDeployment = intent.ID
	c.cfg.InspectLaunch = nil
	call(f.ctx, codes.FailedPrecondition)
	c.cfg.InspectLaunch = inspect
	delete(f.server.keys, "cli")
	call(f.ctx, codes.Unauthenticated)
	f.server.keys["cli"] = f.server.keys["desktop"]
	call(f.ctx, codes.Unauthenticated)
	f.server.keys["cli"] = key
	bad := context.WithValue(context.WithValue(f.ctx, roleKey{}, "desktop"), callerKey{}, cli)
	if reply, err := c.GetLaunchSnapshot(bad, &v1.LaunchSnapshotRequest{Header: f.header(), Generation: wantBoot}); reply != nil || err != denied {
		t.Fatal("desktop supplied another caller")
	}
	ctx := context.WithValue(context.WithValue(f.ctx, roleKey{}, "desktop"), callerKey{}, desktop)
	if got, err := c.Inspect(ctx, &v1.InspectRequest{Header: f.header(), DeploymentId: intent.ID}); got != nil || status.Code(err) != codes.NotFound {
		t.Fatal("ordinary desktop Inspect gained access", err)
	}
	if calls != 0 {
		t.Fatal("unauthorized lookup reached journal")
	}
	if d := call(f.ctx, codes.OK).Deployment; d.ReleaseSha256 != nil || d.Ready != 0 {
		t.Fatal("invented launch evidence")
	}
	evidence = LaunchStatus{Release: [32]byte{2}, Selection: [32]byte{3}, Activation: [32]byte{4}, Approval: [32]byte{5},
		Ready: 3, Retained: 2, ValidUntilMS: f.clock.Now().UnixMilli() + 15000}
	if d := call(f.ctx, codes.OK).Deployment; d.Ready != 3 || d.RetainedRemote != 2 || d.ValidUntilMs != evidence.ValidUntilMS ||
		!bytes.Equal(d.ApprovalSha256, evidence.Approval[:]) || !bytes.Equal(d.ActivationSha256, evidence.Activation[:]) {
		t.Fatal("lost verified decision")
	}
	evidence.HandoverMS = evidence.ValidUntilMS + 40
	evidence.ClockErrorMS = 40
	evidence.ScheduleExpiresMS = evidence.HandoverMS + 60000
	if d := call(f.ctx, codes.OK).Deployment; d.Ready != 3 || d.HandoverMs != evidence.HandoverMS || d.ScheduleExpiresMs != evidence.ScheduleExpiresMS || d.ClockErrorMs != 40 {
		t.Fatal("missing scheduled handover metadata")
	}
	f.clock.Advance(15 * time.Second)
	if d := call(f.ctx, codes.OK).Deployment; d.HandoverMs != evidence.HandoverMS || d.ScheduleExpiresMs != evidence.ScheduleExpiresMS || d.ClockErrorMs != 40 || d.Ready != 0 || d.RetainedRemote != 0 || d.ValidUntilMs != 0 || !bytes.Equal(d.ApprovalSha256, evidence.Approval[:]) {
		t.Fatal("stale counts or lost approval")
	}
	evidence.Selection = [32]byte{}
	call(f.ctx, codes.FailedPrecondition)
	evidence = LaunchStatus{}
	failure = errors.New("private reason")
	call(f.ctx, codes.FailedPrecondition)
	failure = nil
	cancelCtx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	during = cancel
	call(cancelCtx, codes.Canceled)
	during = func() { c.draining = true }
	call(f.ctx, codes.FailedPrecondition)
	prior := calls
	call(f.ctx, codes.FailedPrecondition)
	if calls != prior {
		t.Fatal("draining daemon read launch journal")
	}
	c.draining = false
	during = func() {
		if _, err := db.CancelIntent(f.ctx, cli, intent.ID); err != nil {
			t.Fatal(err)
		}
	}
	call(f.ctx, codes.FailedPrecondition)
	prior = calls
	call(f.ctx, codes.FailedPrecondition)
	if calls != prior {
		t.Fatal("cancelled deployment reached launch journal")
	}
}

func TestLaunchSnapshotClientScope(t *testing.T) {
	const method = v1.Control_GetLaunchSnapshot_FullMethodName
	for _, role := range []string{"cli", "lifecycle", "desktop"} {
		client, f := snapshotClient(t, role)
		req := &v1.LaunchSnapshotRequest{Header: f.header(), Generation: f.server.generation}
		invoke := func(ctx context.Context, path string, msg, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
			if role != "desktop" || req.Generation != f.server.generation {
				t.Fatal("signed request outside role or boot")
			}
			_, err := f.server.authorize(ctx, path, msg.(rpc.ControlRequest))
			return err
		}
		if role != "desktop" {
			if err := client.unary(f.ctx, method, req, &v1.LaunchSnapshot{}, nil, invoke); status.Code(err) != codes.PermissionDenied {
				t.Fatal("client allowed another role", err)
			}
			continue
		}
		req.Generation--
		if err := client.unary(f.ctx, method, req, &v1.LaunchSnapshot{}, nil, invoke); err != unavailable {
			t.Fatal("client accepted previous boot", err)
		}
		req.Generation++
		for _, change := range []string{"valid", "old", "id", "cancelled", "stale"} {
			d := &v1.Deployment{DeploymentId: "dep-" + strings.Repeat("0", 32), PlanSha256: bytes.Repeat([]byte{1}, 32), Phase: "pending", Revision: 4}
			reply := &v1.LaunchSnapshot{RequestId: req.Header.RequestId, Generation: req.Generation, Deployment: d}
			switch change {
			case "old":
				reply.Generation--
			case "id":
				reply.RequestId = "other"
			case "cancelled":
				d.Phase = "cancelled"
			case "stale":
				d.ReleaseSha256, d.SelectionSha256, d.ActivationSha256 = bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
				d.Ready, d.RetainedRemote, d.ValidUntilMs = 3, 2, time.Now().UnixMilli()
			}
			err := client.unary(f.ctx, method, req, reply, nil, invoke)
			if change == "valid" || change == "stale" {
				if err != nil || reply.Deployment == nil || reply.Deployment.Ready != 0 || reply.Deployment.ValidUntilMs != 0 {
					t.Fatal("invalid desktop result", err)
				}
			} else if err != denied || proto.Size(reply) != 0 {
				t.Fatal("invalid desktop result exposed", err)
			}
		}
	}
}
