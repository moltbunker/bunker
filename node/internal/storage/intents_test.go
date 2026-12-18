package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"bunker.local/node/internal/testkit"
)

var (
	testApproval  = fmt.Sprintf("%x", sha256.Sum256([]byte("synthetic signed envelope")))
	otherApproval = fmt.Sprintf("%x", sha256.Sum256([]byte("another signed envelope")))
	laterApproval = fmt.Sprintf("%x", sha256.Sum256([]byte("later signed envelope")))
)

func TestIntentReplayIsolationAndRecovery(t *testing.T) {
	dir := privateDir(t)
	s := mustOpen(t, dir)
	ctx := t.Context()
	const caller, other, request = "cli:pinned-1", "desktop:pinned-1", "request-1"
	digest := sha256.Sum256([]byte("normalized public plan"))
	different := sha256.Sum256([]byte("unrelated plan"))
	if _, err := s.LookupIntent(ctx, caller, request, digest); !errors.Is(err, ErrIntentMissing) {
		t.Fatal("lookup created an intent")
	}
	created, err := s.BeginIntent(ctx, caller, request, digest, testApproval)
	if err != nil || !deploymentName.MatchString(created.ID) || created.Revision != 1 ||
		created.Digest != digest || created.Phase != "pending" || len(created.Leases) != 0 {
		t.Fatal("invalid initial deployment", err)
	}
	if _, err := s.BeginIntent(ctx, caller, request, different, testApproval); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("digest mismatch accepted")
	}
	if _, err := s.LookupIntent(ctx, caller, request, different); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("lookup returned wrong digest")
	}
	if _, err := s.LookupIntent(ctx, other, request, digest); !errors.Is(err, ErrIntentMissing) {
		t.Fatal("cross-caller lookup")
	}
	if _, err := s.InspectIntent(ctx, other, created.ID); !errors.Is(err, ErrIntentMissing) {
		t.Fatal("cross-caller inspect")
	}
	if _, err := s.CancelIntent(ctx, other, created.ID); !errors.Is(err, ErrIntentMissing) {
		t.Fatal("cross-caller cancel")
	}
	if _, err := s.LinkLease(ctx, other, created.ID, "lease-1"); !errors.Is(err, ErrIntentMissing) {
		t.Fatal("cross-caller link")
	}
	separate, err := s.BeginIntent(ctx, other, request, digest, otherApproval)
	if err != nil || separate.ID == created.ID {
		t.Fatal("caller namespace collision")
	}
	for _, lease := range []string{"lease-z", "lease-a", "lease-z"} {
		if _, err := s.LinkLease(ctx, caller, created.ID, lease); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.LinkLease(ctx, other, separate.ID, "lease-z"); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("duplicate lease across deployments")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if !s.Recovered() {
		t.Fatal("unclean restart not observed")
	}
	got, err := s.BeginIntent(ctx, caller, request, digest, laterApproval)
	if err != nil || got.ID != created.ID || got.Digest != digest || got.Phase != "pending" || got.Revision != 3 ||
		!slices.Equal(got.Leases, []string{"lease-z", "lease-a"}) {
		t.Fatal("retry lost lease links or original identity", err)
	}
	var approval string
	if err := s.db.QueryRowContext(ctx, "SELECT approval_id FROM deployment_intent WHERE deployment_id = ?", created.ID).Scan(&approval); err != nil || approval != testApproval {
		t.Fatal("replaced immutable approval")
	}
	got.Leases[0] = "mutated"
	cancelled, err := s.CancelIntent(ctx, caller, created.ID)
	if err != nil || cancelled.Revision != 4 || cancelled.Phase != "cancelled" ||
		!slices.Equal(cancelled.Leases, []string{"lease-z", "lease-a"}) {
		t.Fatal("incorrect terminal state")
	}
	if _, err := s.LinkLease(ctx, caller, created.ID, "lease-new"); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("new link on cancelled deployment")
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	for _, op := range []func() (Intent, error){
		func() (Intent, error) { return s.InspectIntent(ctx, caller, created.ID) },
		func() (Intent, error) { return s.LookupIntent(ctx, caller, request, digest) },
		func() (Intent, error) { return s.BeginIntent(ctx, caller, request, digest, testApproval) },
		func() (Intent, error) { return s.CancelIntent(ctx, caller, created.ID) },
	} {
		if got, err := op(); err != nil || !reflect.DeepEqual(got, cancelled) {
			t.Fatal("terminal intent changed after restart", err)
		}
	}
	if got, err := s.InspectIntent(ctx, other, separate.ID); err != nil || !reflect.DeepEqual(got, separate) {
		t.Fatal("modified unrelated deployment")
	}
	// Cancellation and restart never replenish an approval. A replacement
	// reference supplied on a retry was not consumed by that read.
	for _, principal := range []string{caller, other} {
		if got, err := s.BeginIntent(ctx, principal, "fresh-request", digest, testApproval); !errors.Is(err, ErrIntentConflict) || got.ID != "" {
			t.Fatal("consumed approval reused after restart")
		}
	}
	if _, err := s.BeginIntent(ctx, caller, "fresh-request", digest, laterApproval); err != nil {
		t.Fatal("retry consumed an unrelated approval", err)
	}
}

func TestConcurrentIntentIdempotency(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	type result struct {
		out Intent
		err error
	}
	concurrent := func(op func(int) (Intent, error)) []result {
		all := make([]result, 16)
		var wg sync.WaitGroup
		for i := range all {
			wg.Go(func() { all[i].out, all[i].err = op(i) })
		}
		wg.Wait()
		return all
	}
	plans := [2][32]byte{sha256.Sum256([]byte("plan-a")), sha256.Sum256([]byte("plan-b"))}
	responses := concurrent(func(i int) (Intent, error) { return s.BeginIntent(ctx, "cli", "request", plans[i%2], testApproval) })
	var winner Intent
	for _, r := range responses {
		if r.err == nil {
			winner = r.out
			break
		}
	}
	if winner.ID == "" {
		t.Fatal("no intent persisted")
	}
	for i, r := range responses {
		if plans[i%2] == winner.Digest {
			if r.err != nil || !reflect.DeepEqual(r.out, winner) {
				t.Fatal("divergent successful retry")
			}
		} else if !errors.Is(r.err, ErrIntentConflict) || r.out.ID != "" {
			t.Fatal("conflicting retry leaked a result")
		}
	}
	for _, r := range concurrent(func(int) (Intent, error) { return s.LinkLease(ctx, "cli", winner.ID, "fixture-lease") }) {
		if r.err != nil || r.out.Revision != 2 || len(r.out.Leases) != 1 {
			t.Fatal("non-idempotent lease link", r.err)
		}
	}
	for _, r := range concurrent(func(int) (Intent, error) { return s.CancelIntent(ctx, "cli", winner.ID) }) {
		if r.err != nil || r.out.Revision != 3 || r.out.Phase != "cancelled" {
			t.Fatal("non-idempotent cancellation", r.err)
		}
	}
	successes := 0
	for _, r := range concurrent(func(i int) (Intent, error) {
		return s.BeginIntent(ctx, fmt.Sprintf("client-%d", i), "request", winner.Digest, otherApproval)
	}) {
		if r.err == nil {
			successes++
		} else if !errors.Is(r.err, ErrIntentConflict) || r.out.ID != "" {
			t.Fatal("unexpected response to reused approval")
		}
	}
	if successes != 1 {
		t.Fatal("approval was not consumed exactly once")
	}
}

func TestIntentCancellationAndTransactionRollback(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	ctx := t.Context()
	digest := sha256.Sum256([]byte("plan"))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.BeginIntent(cancelled, "cli", "r", digest, testApproval); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	timeout, stop := context.WithTimeout(ctx, 25*time.Millisecond)
	defer stop()
	_, err = s.BeginIntent(timeout, "cli", "r", digest, testApproval)
	if closeErr := conn.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("pool wait ignored deadline")
	}
	if _, err := s.LookupIntent(ctx, "cli", "r", digest); !errors.Is(err, ErrIntentMissing) {
		t.Fatal("abandoned intent persisted")
	}
	before, err := s.BeginIntent(ctx, "cli", "r", digest, testApproval)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LinkLease(cancelled, "cli", before.ID, "lease"); !errors.Is(err, context.Canceled) {
		t.Fatal("abandoned lease linked")
	}
	if _, err := s.CancelIntent(cancelled, "cli", before.ID); !errors.Is(err, context.Canceled) {
		t.Fatal("abandoned cancel persisted")
	}
	// Fail the second statement of LinkLease after inserting its link. SQLite
	// FAIL leaves prior changes in place unless the caller rolls back.
	_, err = s.db.ExecContext(ctx, "CREATE TEMP TRIGGER fail_revision BEFORE UPDATE OF revision ON deployment_intent BEGIN SELECT RAISE(FAIL,'injected error'); END")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.LinkLease(ctx, "cli", before.ID, "lease"); err == nil || got.ID != "" {
		t.Fatal("published partial result")
	}
	if got, err := s.InspectIntent(ctx, "cli", before.ID); err != nil || !reflect.DeepEqual(got, before) {
		t.Fatal("partial transaction persisted", err)
	}
}

func TestIntentBoundsAndCorruption(t *testing.T) {
	s := mustOpen(t, privateDir(t))
	ctx := t.Context()
	digest := sha256.Sum256([]byte("plan"))
	for _, bad := range []string{testApproval[:63], strings.ToUpper(testApproval), strings.Repeat("z", 64)} {
		if _, err := s.BeginIntent(ctx, "cli", "r", digest, bad); !errors.Is(err, ErrIntentInvalid) {
			t.Fatal("noncanonical approval reference")
		}
	}
	for _, token := range []string{"", "../outside", "bad\nname", "name\x00tail", strings.Repeat("x", 129)} {
		if _, err := s.BeginIntent(ctx, token, "r", digest, testApproval); !errors.Is(err, ErrIntentInvalid) {
			t.Fatal("invalid caller")
		}
		if _, err := s.BeginIntent(ctx, "cli", token, digest, testApproval); !errors.Is(err, ErrIntentInvalid) {
			t.Fatal("invalid request ID")
		}
		if _, err := s.BeginIntent(ctx, "cli", "r", digest, token); !errors.Is(err, ErrIntentInvalid) {
			t.Fatal("invalid approval ID")
		}
	}
	if _, err := s.BeginIntent(ctx, "cli", "r", [32]byte{}, testApproval); !errors.Is(err, ErrIntentInvalid) {
		t.Fatal("accepted zero digest")
	}
	out, err := s.BeginIntent(ctx, "cli", "r", digest, testApproval)
	if err != nil {
		t.Fatal(err)
	}
	const fill = `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<256)
INSERT INTO deployment_lease(lease_id,deployment_id,ordinal) SELECT 'lease-'||i,?,i FROM n`
	if _, err := s.db.ExecContext(ctx, fill, out.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InspectIntent(ctx, "cli", out.ID); !errors.Is(err, ErrState) {
		t.Fatal("ignored inconsistent lease revision")
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE deployment_intent SET revision=257 WHERE deployment_id=?", out.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.InspectIntent(ctx, "cli", out.ID); err != nil || len(got.Leases) != 256 {
		t.Fatal("exact lease limit denied")
	}
	if _, err := s.LinkLease(ctx, "cli", out.ID, "lease-257"); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("lease count unbounded")
	}
}

func TestUpgradePreservesPeerAndInitializesIntents(t *testing.T) {
	old := fstest.MapFS{}
	for _, name := range []string{"00001_node.sql", "00002_peer.sql"} {
		data, err := fs.ReadFile(schema, name)
		if err != nil {
			t.Fatal(err)
		}
		old[name] = &fstest.MapFile{Data: data}
	}
	dir := privateDir(t)
	ctx := t.Context()
	s, err := open(ctx, dir, old)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pin := testkit.NewSigner(t).Public
	if err := s.BindPeer(ctx, pin); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	upgraded := mustOpen(t, dir)
	if got, err := upgraded.PeerPin(ctx); err != nil || !bytes.Equal(got, pin) || upgraded.Generation() != 2 || upgraded.Recovered() {
		t.Fatal("lost prior profile metadata")
	}
	if _, err := upgraded.BeginIntent(ctx, "cli", "request", sha256.Sum256([]byte("plan")), testApproval); err != nil {
		t.Fatal(err)
	}
}
