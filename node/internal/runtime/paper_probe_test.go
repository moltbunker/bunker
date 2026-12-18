package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

func probeRelease(t *testing.T, data []byte, at time.Time) release.Verified {
	t.Helper()
	raw, err := os.ReadFile("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := manifest.ParseYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("disposable probe signer"))
	key := ed25519.NewKeyFromSeed(seed[:])
	r := release.Review{Owner: [32]byte(key.Public().(ed25519.PublicKey)), Agent: sha256.Sum256([]byte("fixture agent")),
		Generation: 1, Evidence: sha256.Sum256([]byte("fixture only")), Issued: at.Unix(), Expires: at.Unix() + 60}
	body, err := release.ForReview(t.Context(), plan, r, data)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := records.Seal(key, body)
	if err != nil {
		t.Fatal(err)
	}
	pin := release.Pin{Network: plan.Network.Alias, Owner: r.Owner, Agent: r.Agent, Generation: r.Generation, Digest: sha256.Sum256(body)}
	v, err := release.Verify(t.Context(), plan, pin, envelope, at)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestPaperProbeRejectsSubstitutions(t *testing.T) {
	capacity, err := scheduler.New(settings.Limits{MaxJobs: 1, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes})
	if err != nil {
		t.Fatal(err)
	}
	p := NewPaperProbe("", [32]byte{}, scratch(t), capacity)
	ctx := t.Context()
	data := []byte("\x00asm\x0d\x00\x01\x00")
	v := probeRelease(t, data, time.Now())
	if err := v.CheckContent(data); err != nil {
		t.Fatal(err)
	}
	// These bytes have a valid public owner approval but are not the
	// independently pinned reference, even if the caller changes both inputs.
	for _, tc := range []struct {
		probe    *PaperProbe
		capacity *scheduler.Scheduler
		release  release.Verified
		want     error
	}{
		{nil, capacity, v, ErrInvocation},
		{p, nil, v, ErrInvocation},
		{p, new(scheduler.Scheduler), v, ErrInvocation},
		{p, capacity, release.Verified{}, release.ErrInvalid},
		{p, capacity, v, release.ErrInvalid},
	} {
		got, err := tc.probe.Check(ctx, tc.capacity, tc.release, data)
		if got != nil || !errors.Is(err, tc.want) {
			t.Fatalf("returned %v, want %v", err, tc.want)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := p.Check(canceled, capacity, v, data); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled operation", err)
	}
	if capacity.Stats().ActiveJobs != 0 || len(p.slots) != 0 {
		t.Fatal("retained probe capacity")
	}
}

func TestPaperProbeRequiresExactStatelessAnswer(t *testing.T) {
	raw, err := os.ReadFile("../../../tests/fixtures/papers.json")
	if err != nil {
		t.Fatal(err)
	}
	var queries []struct{ Route, Input, Reply string }
	if err := json.Unmarshal(raw, &queries); err != nil {
		t.Fatal(err)
	}
	var expected []byte
	for _, q := range queries {
		if q.Route == "search" && q.Input == "search" {
			expected = []byte(q.Reply)
		}
	}
	decision := func(d *wire.Decision) *wire.Result { return &wire.Result{Outcome: &wire.Result_Decision{Decision: d}} }
	if got, err := probeReply(decision(&wire.Decision{Reply: expected})); err != nil || len(expected) == 0 || string(got) != string(expected) {
		t.Fatal("reference answer rejected", err)
	}
	for _, bad := range []*wire.Result{
		nil,
		{Outcome: &wire.Result_Failure{Failure: wire.Failure_FAILURE_TRAP}},
		decision(&wire.Decision{Reply: []byte("p001\np003")}),
		decision(&wire.Decision{Reply: []byte{}}),
		decision(&wire.Decision{Reply: expected, NextState: []byte{}}),
		decision(&wire.Decision{Reply: expected, Effects: []*wire.Effect{{Kind: wire.Effect_KIND_SEND}}}),
	} {
		if got, err := probeReply(bad); got != nil || err == nil {
			t.Fatal("non-reference or effectful probe succeeded")
		}
	}
}
