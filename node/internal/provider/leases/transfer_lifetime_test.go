//go:build darwin || linux

package leases

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

// Use a signed reservation and a real store. The fetch blocks before any
// component can reach the validator. Telemetry and offer readiness are local
// test inputs, as in the other manager tests.
func lifetimeTransfer(t *testing.T, v release.Verified, lifetime time.Duration) *Transfer {
	t.Helper()
	return signedTransfer(t, v, lifetime, 0)
}

func signedTransfer(t *testing.T, v release.Verified, lifetime, startOffset time.Duration) *Transfer {
	t.Helper()
	a, b := freshNode(t), freshNode(t)
	ctx := t.Context()
	if err := b.db.AuthorizeRelease(ctx, v); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(b.profile.Dir(), "objects")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := artifacts.Open(ctx, dir, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	capacity, err := scheduler.New(settings.Limits{
		MaxJobs: 4, MemoryBytes: 2 << 30, StorageBytes: 512 << 20, TrafficBytesPerSecond: 2 << 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := capacity.Update(scheduler.Sample{ObservedAt: now, PowerKnown: true, SleepKnown: true,
		PressureKnown: true, FreeDiskBytes: 4 << 30, FreeMemoryBytes: 4 << 30}); err != nil {
		t.Fatal(err)
	}
	slot := slotFor(a, b, 2, now)
	slot.StartsMS = now.Add(startOffset).UnixMilli()
	slot.Release, slot.WorkerMemoryBytes, slot.EndsMS = v.Pin().Digest, 512<<20, now.Add(lifetime).UnixMilli()
	if !matchesRelease(slot, v) {
		t.Fatal("invalid fixture slot")
	}
	ad, err := provider.New(provider.Config{
		Network: slot.Network, Mode: provider.ProviderOnly,
		Terms: provider.Terms{Limits: slot.Limits, WorkerMemoryBytes: slot.WorkerMemoryBytes, RetentionSeconds: 28800},
		Runtime: func(provider.Terms) provider.RuntimeStatus {
			return provider.RuntimeStatus{Qualified: true, Isolated: true, Ready: true, ObservedAt: time.Now()}
		},
	}, b.id, capacity, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Network: slot.Network, Identity: b.id, Advertiser: ad, Capacity: capacity,
		Store: b.db, Approved: []Slot{slot}, Now: time.Now}
	manager := openManager(t, cfg)
	if _, err := manager.Reserve(ctx, a.id.Public(), propose(t, cfg, a, slot, 1)); err != nil {
		t.Fatal(err)
	}
	return &Transfer{slot: slot, manager: manager, release: v, store: store,
		validator: runtime.NewPaperValidator("", [32]byte{}, "", capacity)}
}

func TestTransferLifetime(t *testing.T) {
	fixture, _, _ := gateFixture(t)
	v := fixture.transfer.release
	for _, scenario := range []string{"expiry", "validation", "shutdown", "caller"} {
		t.Run(scenario, func(t *testing.T) {
			lifetime := time.Minute
			expiring := scenario == "expiry" || scenario == "validation"
			if expiring {
				lifetime = time.Second
			}
			transfer := lifetimeTransfer(t, v, lifetime)
			parent, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			wantEnd := time.UnixMilli(transfer.slot.EndsMS)
			if !expiring {
				wantEnd, _ = parent.Deadline()
			}
			called := false
			err := transfer.retain(parent, func(ctx context.Context, index uint32) ([]byte, error) {
				if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(wantEnd) || called || index != 0 {
					t.Fatal("unexpected transfer deadline or fetch")
				}
				called = true
				switch scenario {
				case "validation":
					// Complete the one signed chunk but hold the manager
					// gate. The pre-validation guard must inherit the
					// earlier lease deadline, not its own three-second limit.
					if err := transfer.manager.enter(ctx); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(transfer.manager.leave)
					return []byte("\x00asm\x0d\x00\x01\x00"), nil
				case "shutdown":
					if err := transfer.manager.Close(); err != nil {
						t.Fatal(err)
					}
				case "caller":
					cancel()
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(3 * time.Second):
					t.Fatal("in-flight fetch survived authority")
					return nil, nil
				}
			})
			want := context.Canceled
			if expiring {
				want = context.DeadlineExceeded
			}
			if !called || !errors.Is(err, want) || scenario != "caller" && parent.Err() != nil {
				t.Fatal("wrong transfer cancellation", err)
			}
			if expiring && time.Since(wantEnd) > time.Second {
				t.Fatal("lease deadline did not interrupt transfer")
			}
			if _, err := transfer.store.Read(t.Context(), v.Component(), v.Size()); !errors.Is(err, artifacts.ErrNotFound) {
				t.Fatal("canceled transfer published data", err)
			}
		})
	}
}
