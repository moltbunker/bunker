package api

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func TestProviderStatusAdmission(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, f := activityControl(t)
		ctx := context.WithValue(f.ctx, roleKey{}, "desktop")
		req := &v1.StatusRequest{Header: f.header()}
		s, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: 512 << 20,
			StorageBytes: 128 << 20, TrafficBytesPerSecond: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		c.cfg.Capacity = s
		read := func(reason string, held uint32) {
			t.Helper()
			got, err := c.GetProviderStatus(ctx, req)
			if err != nil || rpc.CheckProviderStatus(got) != nil || got.Reason != reason ||
				got.Profile != req.Header.Profile || got.Generation != f.server.generation ||
				got.MaxJobs != 1 || got.MemoryBytes != 512<<20 || got.StorageBytes != 128<<20 ||
				got.TrafficBytesPerSecond != 1<<20 || got.HeldJobs != held ||
				got.HeldMemoryBytes != uint64(held)*12 || got.HeldStorageBytes != uint64(held)*34 ||
				got.HeldTrafficBytesPerSecond != uint64(held)*56 {
				t.Fatalf("wanted %s with %d held, got %v, %v", reason, held, got, err)
			}
		}
		sample := func(battery bool) {
			t.Helper()
			time.Sleep(time.Millisecond)
			if err := s.Update(scheduler.Sample{ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true,
				PressureKnown: true, OnBattery: battery, FreeMemoryBytes: 1 << 30, FreeDiskBytes: 1 << 30}); err != nil {
				t.Fatal(err)
			}
		}
		read("telemetry", 0)
		sample(true)
		read("battery", 0)
		job := scheduler.Job{ID: "one", MemoryBytes: 12, StorageBytes: 34, TrafficBytesPerSecond: 56}
		if _, err := s.Reserve(ctx, job); !errors.Is(err, scheduler.ErrPaused) {
			t.Fatal("expected battery refusal", err)
		}
		sample(false)
		read("ready", 0)
		r, err := s.Reserve(ctx, job)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Release()
		read("capacity", 1)
		time.Sleep(scheduler.SampleTTL)
		read("telemetry", 1)
		r.Release()
		if _, err := s.Reserve(ctx, job); !errors.Is(err, scheduler.ErrSample) {
			t.Fatal("expected stale telemetry refusal", err)
		}
		sample(false)
		read("ready", 0)
		s.Drain()
		read("draining", 0)
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if got, err := c.GetProviderStatus(cancelled, req); got != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("cancelled request returned provider data")
		}
		c.cfg.Capacity = nil
		if got, err := c.GetProviderStatus(ctx, req); got != nil || err != unavailable {
			t.Fatal("missing scheduler reported a budget")
		}
	})
}

func TestProviderStatusProof(t *testing.T) {
	const method = v1.Control_GetProviderStatus_FullMethodName
	for _, role := range []string{"cli", "desktop"} {
		c, f := snapshotClient(t, role)
		for _, change := range []string{"valid", "stale", "profile", "unknown"} {
			reply := &v1.ProviderStatus{Profile: c.ep.profile, Generation: f.server.generation, Reason: "disabled"}
			switch change {
			case "stale":
				reply.Generation--
			case "profile":
				reply.Profile = "other"
			case "unknown":
				reply.ProtoReflect().SetUnknown([]byte{96, 1})
			}
			invoke := func(ctx context.Context, path string, req, _ any, _ *grpc.ClientConn, _ ...grpc.CallOption) error {
				r := req.(*v1.StatusRequest)
				if _, err := f.server.authorize(ctx, path, r); err != nil {
					t.Fatal("valid status request denied", err)
				}
				if _, err := f.server.authorize(ctx, path, r); err != denied {
					t.Fatal("replayed status proof", err)
				}
				return nil
			}
			err := c.unary(f.ctx, method, &v1.StatusRequest{Header: f.header()}, reply, nil, invoke)
			if change == "valid" {
				if err != nil || reply.Generation != f.server.generation {
					t.Fatal("valid reply denied", err)
				}
			} else if err != denied || proto.Size(reply) != 0 {
				t.Fatal("exposed invalid reply", change, err)
			}
		}
		signed, err := c.authenticated(f.ctx, v1.Control_GetStatus_FullMethodName, &v1.StatusRequest{Header: f.header()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.server.authorize(f.ctx, method, signed.ControlRequest); err != denied {
			t.Fatal("accepted different method proof", err)
		}
	}
}
