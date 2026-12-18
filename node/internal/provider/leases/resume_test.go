//go:build darwin || linux

package leases

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/provider"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
)

// Sign the reference commitments with a disposable test owner. No component
// bytes or installed executables are present. This fixture can only test
// refusal before the independent validator and worker are launched.
func resumeFixture(t *testing.T, wrongReceipt bool) (*Serving, *Transfer, routing.Grant, routing.Member, p2p.Contact) {
	t.Helper()
	return startupFixture(t, wrongReceipt, false)
}

func startupFixture(t *testing.T, wrongReceipt, backdated bool) (*Serving, *Transfer, routing.Grant, routing.Member, p2p.Contact) {
	t.Helper()
	return startupFixtureWithSkew(t, wrongReceipt, backdated, 0)
}

func startupFixtureWithSkew(t *testing.T, wrongReceipt, backdated bool, skew time.Duration) (*Serving, *Transfer, routing.Grant, routing.Member, p2p.Contact) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	owner, private, err := ed25519.GenerateKey(nil)
	must(err)
	signed := func(data []byte) []byte {
		t.Helper()
		out, err := records.Seal(private, data)
		must(err)
		return out
	}
	digest := func(text string) [32]byte {
		t.Helper()
		raw, err := hex.DecodeString(text)
		must(err)
		return [32]byte(raw)
	}
	yaml, err := os.ReadFile("../../../../paper-index.yaml")
	must(err)
	p, err := manifest.ParseYAML(yaml)
	must(err)
	plan, err := p.Canonical()
	must(err)
	now := time.Now()
	pin := release.Pin{Network: p.Network.Alias, Owner: [32]byte(owner), Agent: [32]byte{42}, Generation: 1}
	raw, err := records.Canonical(map[int]any{
		1: "bunker/public-release", 2: 1, 3: pin.Network, 4: pin.Owner, 5: pin.Agent, 6: pin.Generation,
		7: [32]byte{}, 8: sha256.Sum256(plan), 9: [32]byte{3}, 10: digest(paper.ComponentSHA256), 11: paper.ComponentBytes,
		12: [][32]byte{digest("8be9f5f16a0c1232495667e9983430b19cc3ea56b0b9172aa22f8f2ba8aac658"),
			digest("9b698ee10303e93f249a2de63aff4e33a7e95c1ed8eedb4823c7989f80648a26")},
		13: digest("65c9fd960ee021839410dd1ee57d3eb95ac871484fcb3bac636e61e27f77fd67"),
		14: digest("f9923512e57fc561b6c830cf74fdf3177b01416732f2532d6785f08e2108cc1e"),
		15: p.Name, 16: p.Network.Protocol, 17: p.Network.PublicRoutes, 18: p.Service.Limits,
		19: now.Unix() - 1, 20: now.Unix() + 120,
	})
	must(err)
	pin.Digest = sha256.Sum256(raw)
	v, err := release.Verify(ctx, p, pin, signed(raw), now)
	must(err)
	transfer := signedTransfer(t, v, time.Minute, -100*time.Millisecond)
	m, slot := transfer.manager, transfer.slot
	// The lifetime fixture creates a signed hold under synthetic telemetry.
	// Bind inert installation instances for the local identity checks only.
	replica := runtime.NewPaperReplica("", [32]byte{}, "", m.config.Capacity)
	ad, err := provider.NewPaperAdvertiser(provider.Config{Network: slot.Network, Mode: provider.ProviderOnly,
		Terms: provider.Terms{Limits: slot.Limits, WorkerMemoryBytes: slot.WorkerMemoryBytes, RetentionSeconds: 28800}},
		m.config.Identity, m.config.Capacity, replica, transfer.validator)
	must(err)
	must(m.enter(ctx))
	m.config.Advertiser = ad
	if skew != 0 {
		// Put the local test clock inside the signed window without sleeping.
		m.config.ClockBase, m.config.ClockError = now, skew
		m.config.Now = func() time.Time { return time.Now().Add(skew) }
	}
	receipt := sha256.Sum256(m.held[slot.ID].record.Receipt)
	m.leave()
	if wrongReceipt {
		receipt[0] ^= 1
	}
	service, err := m.ApproveServing(slot, replica)
	must(err)
	local := p2p.Contact{PublicKey: m.config.Identity.Public(), Addrs: []string{"/ip4/127.0.0.1/tcp/4100"}}
	endpoint, err := p2p.ReadinessEndpoint(slot.Network, local)
	must(err)
	member := routing.Member{Slot: slot, Receipt: receipt, Endpoint: endpoint}
	third, _, err := ed25519.GenerateKey(nil)
	must(err)
	first, last := slot, slot
	first.Slot, first.Provider, first.ID, first.Job = 1, slot.Requester, "lease-1", "job-1"
	last.Slot, last.Provider, last.ID, last.Job = 3, [32]byte(third), "lease-3", "job-3"
	schedule := routing.Schedule{Release: pin, Plan: v.PlanDigest(), Deployment: slot.Deployment,
		IssuedMS: time.Now().UnixMilli(), ExpiresMS: slot.EndsMS, Members: []routing.Member{
			{Slot: first, Receipt: [32]byte{1}, Endpoint: [32]byte{4}}, member,
			{Slot: last, Receipt: [32]byte{3}, Endpoint: [32]byte{5}},
		}}
	if backdated {
		schedule.IssuedMS = slot.StartsMS
	}
	raw, err = routing.Payload(v, schedule)
	must(err)
	body, err := records.DecodeUnsigned[map[int]any](raw)
	must(err)
	version := 1
	if skew != 0 {
		version = 2
		fourth, _, err := ed25519.GenerateKey(nil)
		must(err)
		d := first
		d.StartsMS, d.Provider, d.ID, d.Job = schedule.IssuedMS+20_000, [32]byte(fourth), "lease-4", "job-4"
		schedule.Members[0].Slot.EndsMS = d.StartsMS
		body[2], body[10] = version, append(schedule.Members, routing.Member{Slot: d, Receipt: [32]byte{4}, Endpoint: [32]byte{7}})
		raw, err = records.Canonical(body)
		must(err)
	}
	expected := sha256.Sum256(raw)
	approval, err := records.Canonical(map[int]any{
		1: "bunker/paper-launch-approval", 2: version, 3: body, 4: expected, 5: [32]byte{6},
	})
	must(err)
	if skew != 0 {
		grant, err := routing.RecoverWithSkew(ctx, v, expected, signed(approval), m.config.Now(), skew)
		must(err)
		return service, transfer, grant, member, local
	}
	grant, err := routing.Verify(ctx, v, schedule, expected, signed(approval), time.Now())
	must(err)
	return service, transfer, grant, member, local
}

func TestResumeDeniesScheduleBeforeAcceptance(t *testing.T) {
	ctx := t.Context()
	s, transfer, g, m, contact := startupFixture(t, false, true)
	db := s.manager.config.Store
	if err := s.ActivateStaged(ctx, transfer, g, m, contact); !errors.Is(err, ErrDenied) || db.CheckActivation(ctx, g.Release(), g.Digest()) == nil {
		t.Fatal("first activation accepted a backdated schedule", err)
	}
	if err := db.PinActivation(ctx, g.Release(), g.Digest()); err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(ctx, transfer, g, m, contact); !errors.Is(err, ErrDenied) || s.current.Load() != nil || transfer.checked.Load() {
		t.Fatal("recovered a backdated schedule", err)
	}
}

func TestResumeRequiresStoredActivationAndCompleteCache(t *testing.T) {
	ctx := t.Context()
	s, transfer, grant, member, local := resumeFixture(t, false)
	db := s.manager.config.Store
	deny := func(want error) {
		t.Helper()
		err := s.Resume(ctx, transfer, grant, member, local)
		if !errors.Is(err, want) || s.current.Load() != nil || transfer.checked.Load() {
			t.Fatal("unexpected startup result", err, want)
		}
	}
	deny(release.ErrInvalid)
	if db.CheckActivation(ctx, grant.Release(), grant.Digest()) == nil {
		t.Fatal("resume granted activation")
	}
	if err := db.PinActivation(ctx, grant.Release(), grant.Digest()); err != nil {
		t.Fatal(err)
	}
	deny(artifacts.ErrNotFound)
	if err := db.RevokeRelease(ctx, grant.Release()); err != nil {
		t.Fatal(err)
	}
	deny(release.ErrInvalid)
	if s.manager.config.Capacity.Stats().ActiveJobs != 2 {
		t.Fatal("failed startup changed held resources")
	}
}

func TestResumeRejectsMismatchedReceipt(t *testing.T) {
	s, transfer, grant, member, local := resumeFixture(t, true)
	if err := s.manager.config.Store.PinActivation(t.Context(), grant.Release(), grant.Digest()); err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(t.Context(), transfer, grant, member, local); !errors.Is(err, ErrDenied) ||
		s.current.Load() != nil || transfer.checked.Load() {
		t.Fatal("owner-signed member substituted a different local receipt", err)
	}
}

func TestResumeRejectsReleasedLease(t *testing.T) {
	ctx := t.Context()
	s, transfer, grant, member, local := resumeFixture(t, false)
	m := s.manager
	if err := m.config.Store.PinActivation(ctx, grant.Release(), grant.Digest()); err != nil {
		t.Fatal(err)
	}
	rows, err := m.config.Store.HeldLeases(ctx, time.Now().UnixMilli())
	if err != nil || len(rows) != 1 {
		t.Fatal("expected a signed hold", err)
	}
	if err := m.Release(ctx, s.slot.ID, rows[0].Receipt); err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(ctx, transfer, grant, member, local); !errors.Is(err, ErrDenied) ||
		s.current.Load() != nil || transfer.checked.Load() || m.config.Capacity.Stats().ActiveJobs != 0 {
		t.Fatal("restored a released hold", err)
	}
}

func TestResumeScopeAndLifetime(t *testing.T) {
	s, transfer, grant, member, local := resumeFixture(t, false)
	ctx := t.Context()
	deny := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrDenied) {
			t.Fatal("scope rejection", err)
		}
	}
	deny(s.Resume(ctx, nil, grant, member, local))
	deny(s.Resume(ctx, transfer, routing.Grant{}, member, local))
	deny(s.Resume(ctx, transfer, grant, grant.Members()[0], local))
	changed := member
	changed.Receipt[0] ^= 1
	deny(s.Resume(ctx, transfer, grant, changed, local))
	other := local
	other.Addrs = []string{"/ip4/127.0.0.1/tcp/4101"}
	deny(s.Resume(ctx, transfer, grant, member, other))
	other = local
	other.PublicKey = member.Slot.Requester[:]
	deny(s.Resume(ctx, transfer, grant, member, other))
	substitute := &Serving{manager: s.manager, slot: s.slot,
		runner: runtime.NewPaperReplica("", [32]byte{}, "", s.manager.config.Capacity)}
	deny(substitute.Resume(ctx, transfer, grant, member, local))
	wrongValidator := &Transfer{manager: s.manager, slot: s.slot, release: transfer.release, store: transfer.store,
		validator: runtime.NewPaperValidator("", [32]byte{}, "", s.manager.config.Capacity)}
	deny(s.Resume(ctx, wrongValidator, grant, member, local))
	transfer.checked.Store(true)
	deny(s.Resume(ctx, transfer, grant, member, local))
	transfer.checked.Store(false)
	prior := &activePaper{}
	s.current.Store(prior)
	deny(s.Resume(ctx, transfer, grant, member, local))
	if !s.current.CompareAndSwap(prior, nil) {
		t.Fatal("replaced a running service")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Resume(stopped, transfer, grant, member, local); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored caller cancellation", err)
	}
	if err := s.manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(ctx, transfer, grant, member, local); err == nil ||
		s.current.Load() != nil || transfer.checked.Load() {
		t.Fatal("started after shutdown")
	}
}
