//go:build darwin || linux

package routing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
)

// InspectLaunchPacket authenticates relayed claims against independent local
// pins. It cannot establish challenge provenance, journal state, execution or
// permission to serve. ReviewLaunch and the owner authority remain mandatory.
func InspectLaunchPacket(packet []byte, deployment string, selection, digest [32]byte, now time.Time) (LaunchSummary, error) {
	if len(packet) == 0 || len(packet) > 32768 {
		return LaunchSummary{}, ErrInvalid
	}
	p, err := records.DecodeUnsigned[launchPacket](packet)
	if err != nil || p.Domain != "bunker/paper-launch" || p.Version != 1 || len(p.Schedule) > MaxEnvelope-256 {
		return LaunchSummary{}, ErrInvalid
	}
	a, err := records.DecodeUnsigned[activation](p.Schedule)
	if err != nil {
		return LaunchSummary{}, ErrInvalid
	}
	pin, err := pinnedSchedule(a, deployment, selection, digest, now)
	if err != nil {
		return LaunchSummary{}, ErrInvalid
	}
	v, err := release.Verify(context.Background(), inspectionPlan(), pin, p.Release, now)
	if err != nil {
		return LaunchSummary{}, ErrInvalid
	}
	if _, err := RestoreProposal(v, digest, p.Schedule, now); err != nil {
		return LaunchSummary{}, ErrInvalid
	}

	return inspectInitial(v, a.Members, p.Evidence, a.IssuedMS, a.ExpiresMS, now)
}

func inspectInitial(v release.Verified, members [memberCount]Member, evidence [memberCount]launchMember, issued, deadline int64, now time.Time) (LaunchSummary, error) {
	result := LaunchSummary{ValidUntilMS: deadline}
	seen := make(map[[32]byte]bool, 5)
	for i, m := range members {
		e := evidence[i]
		// An absent claim has exactly one encoding, the empty byte string.
		if e.Ready == nil || e.Retained == nil || (len(e.Retained) == 0) != (i == 0) ||
			sha256.Sum256(e.Receipt) != m.Receipt {
			return LaunchSummary{}, ErrInvalid
		}
		ack, err := peer.VerifyLease(m.Slot, e.Proposal, e.Receipt, now)
		if err != nil || ack.AcceptedMS > issued {
			return LaunchSummary{}, ErrInvalid
		}
		for kind, raw := range [...][]byte{e.Ready, e.Retained} {
			if len(raw) == 0 {
				continue
			}
			var claim peer.ClaimTime
			if kind == 0 {
				claim, err = peer.InspectReadiness(m.Slot, m.Receipt, m.Endpoint, raw, now)
				result.Ready++
			} else {
				claim, err = peer.InspectRetentionFor(m.Slot, m.Receipt, m.Endpoint, raw, v.Component(), v.Size(), now)
				result.Retained++
			}
			if err != nil || seen[claim.Challenge] || claim.IssuedMS < ack.AcceptedMS {
				return LaunchSummary{}, ErrInvalid
			}
			seen[claim.Challenge] = true
			result.ValidUntilMS = min(result.ValidUntilMS, claim.ExpiresMS)
			result.RecoveryOnly = result.RecoveryOnly || claim.IssuedMS > issued
		}
	}
	if result.Ready < 2 {
		return LaunchSummary{}, ErrInvalid
	}
	return result, nil
}

// CheckLaunchApproval verifies the signed schedule for a previously selected
// placement. Only LaunchReview.Approval checks the exact evidence and can
// issue a grant from a fresh packet.
func CheckLaunchApproval(approval []byte, deployment string, selection, digest [32]byte, now time.Time) error {
	if len(approval) == 0 || len(approval) > MaxEnvelope {
		return ErrInvalid
	}
	// The embedded key is untrusted until both independent commitments
	// match. Then authenticate the complete envelope under the pinned key.
	envelope, err := records.DecodeUnsigned[[4]any](approval)
	payload, ok := envelope[2].([]byte)
	if err != nil || !ok {
		return ErrInvalid
	}
	candidate, err := records.DecodeUnsigned[launchApproval](payload)
	if err != nil || candidate.Domain != "bunker/paper-launch-approval" || candidate.Version != 1 ||
		candidate.Digest != digest || candidate.Evidence == [32]byte{} {
		return ErrInvalid
	}
	pin, err := pinnedSchedule(candidate.Schedule, deployment, selection, digest, now)
	if err != nil {
		return ErrInvalid
	}
	signed, err := records.OpenTyped[launchApproval](approval, pin.Owner[:])
	if err != nil || signed != candidate {
		return ErrInvalid
	}
	return nil
}

func pinnedSchedule(a activation, deployment string, selection, digest [32]byte, now time.Time) (release.Pin, error) {
	if digest == [32]byte{} || a.Domain != "bunker/paper-activation" || a.Version != 1 ||
		a.Deployment != deployment || a.Network != "research" || hex.EncodeToString(a.Plan[:]) != referencePlan ||
		!records.ValidIssuer(a.Owner[:]) || !inWindow(now, a.IssuedMS, a.ExpiresMS) {
		return release.Pin{}, ErrInvalid
	}
	raw, err := records.Canonical(a)
	if err != nil || len(raw) > MaxEnvelope-256 || sha256.Sum256(raw) != digest {
		return release.Pin{}, ErrInvalid
	}
	pin := release.Pin{Network: a.Network, Owner: a.Owner, Agent: a.Agent, Generation: a.Generation, Digest: a.Release}
	selected, err := selectedMembers(a.Members)
	if err != nil || !MatchesSelection(selection, pin, a.Plan, deployment, selected) {
		return release.Pin{}, ErrInvalid
	}
	// An approval alone has no release body. All slots still need to fit
	// one possible release, whose endpoints are whole positive seconds.
	// Packet inspection also checks the actual signed release.
	p := inspectionPlan()
	last := inspectionExpiry(selected, int64(p.Placement.DurationSeconds))
	start, end, err := memberWindow(pin, deployment, selected, p.Service.Limits, peer.RetentionComponentSize, 1000, last)
	if err != nil || a.IssuedMS < start || a.ExpiresMS > end {
		return release.Pin{}, ErrInvalid
	}
	return pin, nil
}

func inspectionExpiry(selected [memberCount]SelectionMember, durationSeconds int64) int64 {
	earliest := selected[0].Slot.StartsMS
	for _, m := range selected[1:] {
		earliest = min(earliest, m.Slot.StartsMS)
	}
	lastSecond := min(math.MaxInt64/1000, earliest/1000+durationSeconds)
	return lastSecond * 1000
}

// inspectionPlan supplies the sole supported reference profile to the
// existing release verifier when the client has only the selection digest.
// Its canonical hash must equal referencePlan. No policy is installed.
func inspectionPlan() manifest.Plan {
	return manifest.Plan{
		API: "moltbunker/v1alpha1", Name: "paper-index", Interface: "moltbunker:runtime/agent@0.1.0",
		Build: manifest.Build{Source: "./paper-index", Recipe: "rust-component-v1", Visibility: "public", Artifact: "wasm-component",
			RequiredChecks: []string{"interface", "imports", "resource-limits", "fixture-queries", "secret-scan"}},
		Network: manifest.Network{Alias: "research", Membership: "open-read", Protocol: "/research/paper-index/1", PublicRoutes: []string{"search", "document"}, HTTPS: "disabled"},
		Service: manifest.Service{Role: "stateless", Input: "public-index-v1", Capabilities: []string{}, Limits: manifest.Limits{
			InputBytes: 262144, ReplyBytes: 65536, WasmMemoryBytes: 64 << 20, FuelPerEvent: 10_000_000, WallMS: 1000, ParallelEvents: 2}},
		Placement: manifest.Placement{DesiredInstances: 3, LocalIfAvailable: 1, RemoteIfAvailable: 2, MinimumReady: 2, RemoteStorageCopies: 2,
			ProviderClass: "interruptible", DurationSeconds: 28800},
		Offline: manifest.Offline{PublicQueries: "serve-pinned-release", PrivateSubmissions: "queue-ciphertext",
			PrivateProcessing: "wait-for-owner", PrivilegedChanges: "wait-for-owner", AfterExpiry: "stop-serving"},
		Author: manifest.Author{Policy: "research-maintainer", RequestableEffects: []string{"build", "propose-release", "start-service"},
			PublishTarget: "research/paper-index", MaxBuildsPerRevision: 2, Approval: "delegated-within-policy",
			ChangesRequiringNewGrant: []string{"new-capability", "new-destination", "new-data-class", "increased-budget"}},
	}
}
