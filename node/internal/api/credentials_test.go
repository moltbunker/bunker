package api

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
	"bunker.local/node/internal/storage"
	"bunker.local/node/internal/testkit"
)

func TestLifecycleStopRequiresDrainedIdleNode(t *testing.T) {
	ctx := context.WithValue(t.Context(), roleKey{}, "lifecycle")
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := capacity.Update(scheduler.Sample{
		ObservedAt: time.Now(), PowerKnown: true, SleepKnown: true, PressureKnown: true,
		FreeDiskBytes: 1 << 30, FreeMemoryBytes: 1 << 30,
	}); err != nil {
		t.Fatal(err)
	}
	reservation, err := capacity.Reserve(ctx, scheduler.Job{ID: "hold", MemoryBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Release()
	c := &control{cfg: Config{Capacity: capacity}, auth: &auth{},
		commits: make(chan struct{}, 1), changed: make(chan struct{}), halt: make(chan struct{})}
	req := &v1.StopRequest{Header: &v1.Header{RequestId: "fixture"}}
	if _, err := c.Stop(ctx, req); !errors.Is(err, unavailable) || capacity.Stats().Draining {
		t.Fatal("stop implicitly drained an active node")
	}
	if err := c.drain(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Stop(ctx, req); !errors.Is(err, unavailable) {
		t.Fatal("stop interrupted a pending job")
	}
	reservation.Release()
	if reply, err := c.Stop(ctx, req); err != nil || reply.RequestId != "fixture" {
		t.Fatal("could not stop a drained idle node")
	}
}

func TestControlEnrollmentSurvivesRestart(t *testing.T) {
	ctx := t.Context()
	ep := privateEndpoint(t)
	peer := testkit.NewSigner(t).Public
	enroll := func(enabled, allowed bool) {
		t.Helper()
		db, err := storage.Open(ctx, ep.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := db.BindPeer(ctx, peer); err != nil {
			t.Fatal(err)
		}
		a := &auth{keys: map[string]secret{}}
		defer a.clear()
		err = a.enroll(ep, Config{State: db, DesktopLifecycle: enabled})
		if !allowed {
			if !errors.Is(err, ErrLocal) {
				t.Fatal("accepted missing or replaced credential")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := a.keys["lifecycle"]; ok != enabled {
			t.Fatal("lifecycle access did not reflect explicit opt-in")
		}
		if err := db.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
	}
	enroll(false, true)
	if _, err := os.Lstat(filepath.Join(ep.dir, "control-lifecycle.key")); !os.IsNotExist(err) {
		t.Fatal("provisioned lifecycle credential without opt-in")
	}
	enroll(true, true)
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		key := filepath.Join(ep.dir, "control-"+role+".key")
		saved := key + ".saved"
		if err := os.Rename(key, saved); err != nil {
			t.Fatal(err)
		}
		enroll(true, false)
		if _, err := os.Lstat(key); !os.IsNotExist(err) {
			t.Fatal("silently provisioned new role")
		}
		if role == "lifecycle" {
			enroll(false, true)
		}
		var substitute secret
		rand.Read(substitute[:])
		if err := os.WriteFile(key, substitute[:], 0600); err != nil {
			t.Fatal(err)
		}
		enroll(true, false)
		if err := os.Rename(saved, key); err != nil {
			t.Fatal(err)
		}
		enroll(true, true)
	}
}
