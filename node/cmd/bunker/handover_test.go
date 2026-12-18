package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/placement"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/routing"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

// Use disposable identities and signed test claims. No transport, stored
// component, live worker or owner journal is involved in this CLI check.
func signedHandoverFixture(t *testing.T) (*pb.PrepareLaunchResponse, []byte) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	q := readPlacementFixture(t, -1)
	q.Generation = launchTransport().snapshot.Generation
	q.HandoverMs = q.StartMs + 60_000
	q.Members = append(q.Members, &pb.PlacementTarget{Job: "job-4", Lease: "lease-4", Addresses: []string{"/ip4/127.0.0.1/tcp/9004"}})
	var ids [4]*peer.Identity
	for i := range ids {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		must(err)
		must(os.Chmod(dir, 0o700))
		id, err := peer.LoadOrCreate(dir)
		must(err)
		t.Cleanup(func() { _ = id.Close() })
		ids[i], q.Members[i].Provider = id, id.Public()
	}
	now := time.Now()
	selection, err := placement.Verify(ctx, q, now)
	must(err)
	v := selection.Release
	s := routing.Schedule{Release: v.Pin(), Plan: v.PlanDigest(), Deployment: q.DeploymentId, IssuedMS: now.UnixMilli(), ExpiresMS: q.EndMs}
	var leases [4]routing.LeaseEvidence
	var claims [3]routing.Claims
	for i, m := range append(selection.Members[:], *selection.Standby) {
		l, id := m.Slot, ids[i]
		nonce := [32]byte{byte(i + 1)}
		offer, err := id.SignOffer(peer.ResourceOffer{
			Network: l.Network, Provider: l.Provider, Requester: l.Requester, Nonce: nonce,
			IssuedMS: s.IssuedMS, ExpiresMS: s.IssuedMS + 10_000,
			Capacity:  peer.OfferCapacity{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: l.StorageBytes, TrafficBytesPerSecond: l.TrafficBytesPerSecond},
			Terms:     peer.OfferTerms{Limits: l.Limits, WorkerMemoryBytes: l.WorkerMemoryBytes, RetentionSeconds: 180},
			Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
		})
		must(err)
		proposal, err := ids[0].ProposeLease(l, offer, nonce, now)
		must(err)
		receipt, err := id.AcceptLease(l, proposal, now)
		must(err)
		leases[i] = routing.LeaseEvidence{Proposal: proposal, Receipt: receipt}
		hash := sha256.Sum256(receipt)
		s.Members = append(s.Members, routing.Member{Slot: l, Receipt: hash, Endpoint: m.Endpoint})
		if i == 0 || i == 3 {
			continue
		}
		p := peer.Probe{Slot: l, Receipt: hash, Endpoint: m.Endpoint, Challenge: [32]byte{byte(i + 10)}, IssuedMS: s.IssuedMS}
		ready, err := id.SignReadiness(p, []byte("p002\np003"), now)
		must(err)
		claims[i].Ready = routing.Observation{Probe: p, Signed: ready}
		p.Challenge[0] += 10
		retained, err := id.SignRetention(p, now)
		must(err)
		claims[i].Retained = routing.Observation{Probe: p, Signed: retained}
	}
	review, err := routing.ReviewHandover(ctx, v, q.ReleaseApproval, s, leases, claims)
	must(err)
	_, raw, err := review.Proposal()
	must(err)
	schedule, err := records.DecodeUnsigned[any](raw)
	must(err)
	packet, digest := review.Packet(), review.Digest()
	payload, err := records.Canonical(map[int]any{
		1: "bunker/paper-launch-approval", 2: 2, 3: schedule, 4: digest, 5: sha256.Sum256(packet),
	})
	must(err)
	approval, err := records.Seal(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)), payload)
	must(err)
	return &pb.PrepareLaunchResponse{RequestId: "prepare", Generation: q.Generation, DeploymentId: q.DeploymentId,
		SelectionSha256: selection.Digest[:], ActivationSha256: digest[:], Packet: packet}, approval
}

func TestHandoverLaunchCLI(t *testing.T) {
	ctx := t.Context()
	packet, approval := signedHandoverFixture(t)
	req := &pb.PrepareLaunchRequest{Header: launchHeader("prepare"), DeploymentId: packet.DeploymentId, SelectionSha256: packet.SelectionSha256}
	options := controlOptions{placement: placementOptions{deployment: req.DeploymentId}, activation: hex.EncodeToString(packet.ActivationSha256)}
	var out bytes.Buffer
	for _, enabled := range []bool{false, true} {
		req.Standby = enabled
		client := launchTransport()
		client.prepared = packet
		err := submitPrepareLaunch(ctx, client, launchHeader("status"), req, json.NewEncoder(&out))
		if !enabled {
			if !errors.Is(err, errReply) || out.Len() != 0 {
				t.Fatal("returned a handover packet without opt-in", err)
			}
			continue
		}
		var result struct {
			Packet   string `json:"packet_hex"`
			Ready    int    `json:"ready"`
			Retained int    `json:"retained_remote"`
		}
		if err != nil || json.Unmarshal(out.Bytes(), &result) != nil || result.Packet != hex.EncodeToString(packet.Packet) || result.Ready != 2 || result.Retained != 2 {
			t.Fatal("handover packet or evidence counts changed", err)
		}
	}
	out.Reset()
	cmd := &cobra.Command{}
	load := func() (*pb.CommitLaunchRequest, error) {
		cmd.SetIn(strings.NewReader(hex.EncodeToString(approval)))
		return options.loadCommit(ctx, cmd, "-", [32]byte(packet.SelectionSha256))
	}
	options.placement.standby = false
	if _, err := load(); !errors.Is(err, errInput) {
		t.Fatal("loaded v2 approval without opt-in", err)
	}
	options.placement.standby = true
	commit, err := load()
	if err != nil || !commit.Standby || !bytes.Equal(commit.ActivationApproval, approval) {
		t.Fatal("v2 approval rejected or changed", err)
	}
	commit.Header = launchHeader("commit")
	hash := sha256.Sum256(approval)
	run := func(candidate *pb.CommitLaunchRequest) (int, error) {
		client := launchTransport()
		client.committed = &pb.CommitLaunchResponse{RequestId: "commit", Generation: packet.Generation,
			DeploymentId: req.DeploymentId, SelectionSha256: req.SelectionSha256, ActivationSha256: packet.ActivationSha256, ApprovalSha256: hash[:]}
		err := submitCommitLaunch(ctx, client, launchHeader("status"), candidate, json.NewEncoder(&out))
		return client.calls, err
	}
	commit.Standby = false
	if calls, err := run(commit); !errors.Is(err, errInput) || calls != 1 || out.Len() != 0 {
		t.Fatal("v2 commit sent without opt-in", err)
	}
	legacy := commitFixture(t)
	legacy.Standby = true
	if calls, err := run(legacy); !errors.Is(err, errInput) || calls != 1 || out.Len() != 0 {
		t.Fatal("v1 commit sent in standby mode", err)
	}
	commit.Standby = true
	if calls, err := run(commit); err != nil || calls != 2 || !strings.Contains(out.String(), hex.EncodeToString(hash[:])) {
		t.Fatal("standby commit confirmation", err)
	}
}
