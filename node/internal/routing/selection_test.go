//go:build darwin || linux

package routing_test

import (
	"crypto/sha256"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

func selected(s routing.Schedule) [3]routing.SelectionMember {
	var members [3]routing.SelectionMember
	for i, m := range s.Members {
		members[i] = routing.SelectionMember{Slot: m.Slot, Endpoint: m.Endpoint}
	}
	return members
}

func denySelection(t *testing.T, v release.Verified, deployment string, members [3]routing.SelectionMember) {
	t.Helper()
	if digest, err := routing.SelectPlacement(v, deployment, members); !errors.Is(err, routing.ErrInvalid) || digest != [32]byte{} {
		t.Fatal("invalid selection returned a commitment", err)
	}
}

func TestSelectionCommitmentAndSeparation(t *testing.T) {
	v, s := fixture(t, plan(t), component)
	members := selected(s)
	// Construct the outer and member wire keys independently. The entire
	// 19-field lease slot goes into the commitment, including its ceilings.
	p := v.Pin()
	var wireMembers []map[int]any
	for _, m := range members {
		wireMembers = append(wireMembers, map[int]any{1: m.Slot, 2: m.Endpoint})
	}
	raw := canonical(t, map[int]any{
		1: "bunker/paper-selection", 2: 1, 3: p.Network, 4: p.Owner, 5: p.Agent, 6: p.Generation,
		7: p.Digest, 8: v.PlanDigest(), 9: s.Deployment, 10: wireMembers,
	})
	want := sha256.Sum256(raw)
	for range 3 {
		got, err := routing.SelectPlacement(v, s.Deployment, members)
		if err != nil || got != want {
			t.Fatal("selection encoding changed", err)
		}
	}
	g := grant(t, v, s)
	if g.Digest() == want {
		t.Fatal("selection reused activation domain")
	}
	now := time.UnixMilli(s.IssuedMS)
	if g, err := routing.Recover(t.Context(), v, want, signedApproval(t, 1, wire(s)), now); !errors.Is(err, routing.ErrInvalid) || g != (routing.Grant{}) {
		t.Fatal("selection digest substituted for activation", err)
	}
	if _, err := routing.RestoreProposal(v, want, raw, now); !errors.Is(err, routing.ErrInvalid) {
		t.Fatal("selection bytes substituted for launch request", err)
	}
	s.Members[0].Receipt = [32]byte{}
	reject(t, v, s)
	if got, err := routing.SelectPlacement(v, s.Deployment, selected(s)); err != nil || got != want {
		t.Fatal("receipt required before reservation", err)
	}
}

func TestSelectionBindsEveryMember(t *testing.T) {
	v, s := fixture(t, plan(t), component)
	base := selected(s)
	digest, err := routing.SelectPlacement(v, s.Deployment, base)
	must(t, err)
	different := func(deployment string, members [3]routing.SelectionMember) {
		t.Helper()
		if got, err := routing.SelectPlacement(v, deployment, members); err != nil || got == digest {
			t.Fatal("valid replacement did not produce a distinct commitment", err)
		}
	}
	for i := range base {
		for _, change := range []func(*routing.SelectionMember){
			func(m *routing.SelectionMember) { m.Endpoint[0]++ },
			func(m *routing.SelectionMember) { m.Slot.Job += "-new" },
			func(m *routing.SelectionMember) { m.Slot.ID += "-new" },
			func(m *routing.SelectionMember) { m.Slot.StorageBytes++ },
			func(m *routing.SelectionMember) { m.Slot.WorkerMemoryBytes++ },
			func(m *routing.SelectionMember) { m.Slot.TrafficBytesPerSecond = 328017 },
			func(m *routing.SelectionMember) { m.Slot.StartsMS++ },
			func(m *routing.SelectionMember) { m.Slot.EndsMS-- },
		} {
			other := base
			change(&other[i])
			different(s.Deployment, other)
		}
	}
	other := base
	other[2].Slot.Provider = pub(5)
	different(s.Deployment, other)
	other = base
	deployment := "dep-" + strings.Repeat("a", 32)
	for i := range other {
		other[i].Slot.Deployment = deployment
	}
	different(deployment, other)
}

func TestSelectionRejectsSubstitution(t *testing.T) {
	v, s := fixture(t, plan(t), component)
	base := selected(s)
	denySelection(t, release.Verified{}, s.Deployment, base)
	denySelection(t, v, "dep-"+strings.Repeat("b", 32), base)
	denySelection(t, v, s.Deployment, [3]routing.SelectionMember{})
	wrong, proposal := fixture(t, plan(t), strings.Repeat("12", 32))
	denySelection(t, wrong, proposal.Deployment, selected(proposal))
	p := plan(t)
	p.Placement.MinimumReady = 1
	wrong, proposal = fixture(t, p, component)
	denySelection(t, wrong, proposal.Deployment, selected(proposal))

	type members = [3]routing.SelectionMember
	for name, change := range map[string]func(*members){
		"missing":      func(m *members) { m[2] = routing.SelectionMember{} },
		"order":        func(m *members) { m[1], m[2] = m[2], m[1] },
		"slot":         func(m *members) { m[2].Slot.Slot = 4 },
		"hybrid":       func(m *members) { m[0].Slot.Provider = pub(6) },
		"remote":       func(m *members) { m[1].Slot.Provider = pub(2) },
		"owner":        func(m *members) { m[2].Slot.Provider = pub(1) },
		"bad-key":      func(m *members) { m[2].Slot.Provider = [32]byte{1} },
		"provider":     func(m *members) { m[1].Slot.Provider = m[2].Slot.Provider },
		"requester":    func(m *members) { m[2].Slot.Requester = pub(6) },
		"lease":        func(m *members) { m[1].Slot.ID = m[0].Slot.ID },
		"job":          func(m *members) { m[2].Slot.Job = m[0].Slot.Job },
		"bad-job":      func(m *members) { m[1].Slot.Job = "a/b" },
		"endpoint":     func(m *members) { m[2].Endpoint = m[1].Endpoint },
		"no-endpoint":  func(m *members) { m[0].Endpoint = [32]byte{} },
		"network":      func(m *members) { m[1].Slot.Network = "other" },
		"deployment":   func(m *members) { m[2].Slot.Deployment = "dep-" + strings.Repeat("f", 32) },
		"release":      func(m *members) { m[2].Slot.Release[0]++ },
		"agent":        func(m *members) { m[1].Slot.Agent[0]++ },
		"generation":   func(m *members) { m[0].Slot.Generation++ },
		"limits":       func(m *members) { m[1].Slot.Limits.FuelPerEvent-- },
		"memory":       func(m *members) { m[0].Slot.WorkerMemoryBytes-- },
		"storage":      func(m *members) { m[1].Slot.StorageBytes-- },
		"traffic":      func(m *members) { m[2].Slot.TrafficBytesPerSecond = 328016 },
		"spend":        func(m *members) { m[0].Slot.MaxSpendMicrounits++ },
		"privacy":      func(m *members) { m[1].Slot.Privacy = "private" },
		"cancellation": func(m *members) { m[2].Slot.Cancellation = "" },
		"too-early":    func(m *members) { m[0].Slot.StartsMS-- },
		"too-late":     func(m *members) { m[1].Slot.EndsMS++ },
		"overflow":     func(m *members) { m[0].Slot.StartsMS, m[0].Slot.EndsMS = math.MinInt64, math.MaxInt64 },
	} {
		t.Run(name, func(t *testing.T) {
			m := base
			change(&m)
			denySelection(t, v, s.Deployment, m)
		})
	}
}

func TestSelectionRequiresCommonLeaseWindow(t *testing.T) {
	v, s := fixture(t, plan(t), component)
	const split int64 = issued*1000 + 30000
	s.Members[1].Slot.EndsMS = split
	for _, start := range []int64{split + 1, split} {
		s.Members[2].Slot.StartsMS = start
		denySelection(t, v, s.Deployment, selected(s))
	}
	// The common window is exactly one millisecond. Activation still
	// requires that the full signed interval fit inside that one millisecond.
	s.Members[2].Slot.StartsMS = split - 1
	_, err := routing.SelectPlacement(v, s.Deployment, selected(s))
	must(t, err)
	s.IssuedMS, s.ExpiresMS = split-1, split
	grant(t, v, s)
	s.IssuedMS--
	reject(t, v, s)
	s.IssuedMS, s.ExpiresMS = split-1, split+1
	reject(t, v, s)
}
