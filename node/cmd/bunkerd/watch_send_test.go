package main

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/routing"
)

func watchIdentity(t *testing.T, dir string) *peer.Identity {
	t.Helper()
	id, err := peer.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := id.Close(); err != nil {
			t.Error(err)
		}
	})
	return id
}

func watchClaims(t *testing.T, provider *peer.Identity) (routing.Conflict, []string) {
	t.Helper()
	requester := watchIdentity(t, testDirectory(t))
	now := time.Now()
	s := peer.LeaseSlot{
		Network: "research", Provider: [32]byte(provider.Public()), Requester: [32]byte(requester.Public()),
		Agent: [32]byte{1}, Release: [32]byte{2}, Deployment: "dep-" + strings.Repeat("a", 32), Job: "job", ID: "lease",
		Slot: 2, Generation: 1, StartsMS: now.UnixMilli(), EndsMS: now.Add(time.Minute).UnixMilli(),
		Limits:            manifest.Limits{InputBytes: 64, ReplyBytes: 64, WasmMemoryBytes: 1 << 20, FuelPerEvent: 100, WallMS: 1000, ParallelEvents: 1},
		WorkerMemoryBytes: 2 << 20, StorageBytes: 512, TrafficBytesPerSecond: 1024, Privacy: "public", Cancellation: peer.ReleaseRule,
	}
	var pair routing.Conflict
	var lines []string
	for i := range pair {
		nonce := [32]byte{byte(i + 1)}
		offer, err := provider.SignOffer(peer.ResourceOffer{
			Network: s.Network, Provider: s.Provider, Requester: s.Requester, Nonce: nonce,
			IssuedMS: now.UnixMilli(), ExpiresMS: now.Add(time.Second).UnixMilli(),
			Capacity:  peer.OfferCapacity{MaxJobs: 1, MemoryBytes: s.WorkerMemoryBytes, StorageBytes: s.StorageBytes, TrafficBytesPerSecond: s.TrafficBytesPerSecond},
			Terms:     peer.OfferTerms{Limits: s.Limits, WorkerMemoryBytes: s.WorkerMemoryBytes, RetentionSeconds: 60},
			Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
		})
		if err != nil {
			t.Fatal(err)
		}
		proposal, err := requester.ProposeLease(s, offer, nonce, now)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := provider.AcceptLease(s, proposal, now)
		if err != nil {
			t.Fatal(err)
		}
		pair[i] = routing.LeaseClaim{Proposal: proposal, Receipt: receipt}
		lines = append(lines, hex.EncodeToString(proposal), hex.EncodeToString(receipt))
	}
	return pair, lines
}

func TestWatchConflictFile(t *testing.T) {
	provider := watchIdentity(t, testDirectory(t))
	key := [32]byte(provider.Public())
	_, lines := watchClaims(t, provider)
	path := filepath.Join(testDirectory(t), "claims")
	full := strings.Join(lines, "\n")
	for _, raw := range []string{
		"", strings.Repeat("0", 22000), full + "\n\n", full + "\n1", strings.ToUpper(full), full[:len(full)-1],
		strings.Join([]string{lines[0], lines[1], lines[0], lines[1]}, "\n"),
		strings.Join([]string{lines[0], lines[1], lines[2], lines[1]}, "\n"),
	} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readWatchConflict(t.Context(), path, key, 2); !errors.Is(err, errWatchArgs) {
			t.Fatal("accepted invalid evidence", err)
		}
	}
	if err := os.WriteFile(path, []byte(full), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readWatchConflict(t.Context(), path, key, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := readWatchConflict(t.Context(), path, key, 4); !errors.Is(err, errWatchArgs) {
		t.Fatal("wrong member accepted")
	}
	wrong := watchIdentity(t, testDirectory(t))
	if _, err := readWatchConflict(t.Context(), path, [32]byte(wrong.Public()), 2); !errors.Is(err, errWatchArgs) {
		t.Fatal("wrong signer accepted")
	}
}
