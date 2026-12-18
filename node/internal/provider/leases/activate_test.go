//go:build darwin || linux

package leases

import (
	"context"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

func TestActivateStagedRequiresLocalAuthorityAndCompleteCache(t *testing.T) {
	ctx := t.Context()
	s, transfer, grant, member, local := resumeFixture(t, false)
	db := s.manager.config.Store
	deny := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) || s.current.Load() != nil || transfer.checked.Load() {
			t.Fatal("unexpected startup state", err, want)
		}
		if !errors.Is(db.CheckActivation(ctx, grant.Release(), grant.Digest()), release.ErrInvalid) {
			t.Fatal("failed startup pinned a schedule")
		}
	}
	other := p2p.Contact{PublicKey: local.PublicKey, Addrs: []string{"/ip4/127.0.0.1/tcp/4101"}}
	deny(s.ActivateStaged(ctx, transfer, grant, member, other), ErrDenied)
	other.PublicKey, other.Addrs = member.Slot.Requester[:], local.Addrs
	deny(s.ActivateStaged(ctx, transfer, grant, member, other), ErrDenied)
	deny(s.ActivateStaged(ctx, transfer, grant, grant.Members()[0], local), ErrDenied)
	deny(s.ActivateStaged(ctx, transfer, routing.Grant{}, member, local), ErrDenied)
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	deny(s.ActivateStaged(stopped, transfer, grant, member, local), context.Canceled)

	// With the same valid release and signed grant, only explicit activation
	// can reach the cache without a previously pinned activation.
	deny(s.Resume(ctx, transfer, grant, member, local), release.ErrInvalid)
	deny(s.ActivateStaged(ctx, transfer, grant, member, local), artifacts.ErrNotFound)
	deny(s.Resume(ctx, transfer, grant, member, local), release.ErrInvalid)
	if err := db.RevokeRelease(ctx, grant.Release()); err != nil {
		t.Fatal(err)
	}
	deny(s.ActivateStaged(ctx, transfer, grant, member, local), release.ErrInvalid)
	if !errors.Is(db.CheckRelease(ctx, grant.Release()), release.ErrInvalid) {
		t.Fatal("activation reauthorized revoked release")
	}
}

func TestActivateStagedChecksPriorPinBeforeCache(t *testing.T) {
	ctx := t.Context()
	s, transfer, grant, member, local := resumeFixture(t, false)
	db := s.manager.config.Store
	pin, digest := grant.Release(), grant.Digest()
	if err := db.CheckActivationCandidate(ctx, pin, digest); err != nil {
		t.Fatal("empty activation must allow preflight", err)
	}
	if !errors.Is(db.CheckActivation(ctx, pin, digest), release.ErrInvalid) {
		t.Fatal("preflight authorized a schedule")
	}
	for _, invalid := range [][32]byte{{}, pin.Digest} {
		if !errors.Is(db.CheckActivationCandidate(ctx, pin, invalid), release.ErrInvalid) {
			t.Fatal("preflight accepted an invalid digest")
		}
	}
	stale := pin
	stale.Generation++
	if !errors.Is(db.CheckActivationCandidate(ctx, stale, digest), release.ErrInvalid) {
		t.Fatal("preflight accepted another generation")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(db.CheckActivationCandidate(stopped, pin, digest), context.Canceled) {
		t.Fatal("preflight ignored cancellation")
	}

	// The same staged object remains absent throughout. A conflicting pin
	// must be rejected before attempting to open or validate that object.
	if err := s.ActivateStaged(ctx, transfer, grant, member, local); !errors.Is(err, artifacts.ErrNotFound) {
		t.Fatal("expected an empty cache", err)
	}
	prior := digest
	prior[0] ^= 1
	if err := db.PinActivation(ctx, pin, prior); err != nil {
		t.Fatal(err)
	}
	if err := db.CheckActivationCandidate(ctx, pin, prior); err != nil {
		t.Fatal("preflight denied the exact retry", err)
	}
	if err := s.ActivateStaged(ctx, transfer, grant, member, local); !errors.Is(err, release.ErrInvalid) ||
		errors.Is(err, artifacts.ErrNotFound) || s.current.Load() != nil || transfer.checked.Load() {
		t.Fatal("conflicting pin passed preflight", err)
	}
	if err := db.CheckActivation(ctx, pin, prior); err != nil {
		t.Fatal("preflight changed the prior activation", err)
	}
	if err := db.RevokeRelease(ctx, pin); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(db.CheckActivationCandidate(ctx, pin, prior), release.ErrInvalid) {
		t.Fatal("preflight accepted the exact pin on a revoked release")
	}
}

func TestActivateStagedRejectsSubstitutedReceipt(t *testing.T) {
	ctx := t.Context()
	s, transfer, grant, member, local := resumeFixture(t, true)
	if err := s.ActivateStaged(ctx, transfer, grant, member, local); !errors.Is(err, ErrDenied) ||
		s.current.Load() != nil || transfer.checked.Load() ||
		s.manager.config.Store.CheckActivation(ctx, grant.Release(), grant.Digest()) == nil {
		t.Fatal("accepted a different receipt in the signed schedule", err)
	}
}

// Exercise the final refusal boundary directly. In each case a conflicting
// decision or cancellation has won since the last preflight check.
func TestActivateStagedCommitRefusals(t *testing.T) {
	ctx := t.Context()
	s, transfer, grant, member, _ := resumeFixture(t, false)
	m := s.manager
	db := m.config.Store
	candidate := &activePaper{transfer: transfer, grant: grant, member: member}
	deny := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) || s.current.Load() != nil || transfer.checked.Load() ||
			!errors.Is(db.CheckActivation(ctx, grant.Release(), grant.Digest()), release.ErrInvalid) {
			t.Fatal("unexpected commit or serving state", err, want)
		}
	}
	deny(s.commitStartup(ctx, candidate, requireActivation), release.ErrInvalid)

	// A canceled caller must not wait for the manager lock or update the pin.
	if err := m.enter(ctx); err != nil {
		t.Fatal(err)
	}
	stopped, cancel := context.WithCancel(ctx)
	result := make(chan error, 1)
	go func() { result <- s.commitStartup(stopped, candidate, approveStaged) }()
	cancel()
	select {
	case err := <-result:
		m.leave()
		deny(err, context.Canceled)
	case <-time.After(time.Second):
		m.leave()
		t.Fatal("ignored cancellation waiting for admission")
	}

	other := grant.Digest()
	other[0] ^= 1
	if err := db.PinActivation(ctx, grant.Release(), other); err != nil {
		t.Fatal(err)
	}
	deny(s.commitStartup(ctx, candidate, approveStaged), release.ErrInvalid)
	if err := db.CheckActivation(ctx, grant.Release(), other); err != nil {
		t.Fatal("changed the prior activation", err)
	}
	rows, err := db.HeldLeases(ctx, time.Now().UnixMilli())
	if err != nil || len(rows) != 1 {
		t.Fatal("expected a signed hold", err)
	}
	if err := m.Release(ctx, member.Slot.ID, rows[0].Receipt); err != nil {
		t.Fatal(err)
	}
	deny(s.commitStartup(ctx, candidate, approveStaged), ErrDenied)
}
