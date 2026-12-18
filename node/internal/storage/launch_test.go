package storage

import (
	"bytes"
	"database/sql"
	"errors"
	"io/fs"
	"reflect"
	"testing"
	"testing/fstest"

	"bunker.local/node/internal/storage/statedb"
)

func TestLaunchUpgradePreservesActivationWithoutInferringLaunch(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	names, err := fs.Glob(schema, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	v12 := fstest.MapFS{}
	for _, name := range names {
		if name >= "00013_" {
			continue
		}
		raw, err := fs.ReadFile(schema, name)
		if err != nil {
			t.Fatal(err)
		}
		v12[name] = &fstest.MapFile{Data: raw}
	}
	old, err := open(ctx, dir, v12)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	verified := signedRelease(t, 1, [32]byte{}, 1, 1)
	activation := [32]byte{22}
	if err := old.AuthorizeRelease(ctx, verified); err != nil {
		t.Fatal(err)
	}
	if err := old.PinActivation(ctx, verified.Pin(), activation); err != nil {
		t.Fatal(err)
	}
	prior, err := old.BeginIntent(ctx, "cli", "prior", [32]byte{1}, testApproval)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}

	s := mustOpen(t, dir)
	if s.Generation() != 2 || s.Recovered() {
		t.Fatal("upgrade changed lifecycle")
	}
	if err := s.CheckActivation(ctx, verified.Pin(), activation); err != nil {
		t.Fatal("lost prior activation", err)
	}
	if err := s.PinActivation(ctx, verified.Pin(), [32]byte{23}); err == nil {
		t.Fatal("upgrade allowed a competing activation")
	}
	if got, err := s.InspectIntent(ctx, "cli", prior.ID); err != nil || !reflect.DeepEqual(got, prior) {
		t.Fatal("upgrade changed intent", err)
	}
	q := statedb.New(s.db)
	if n, err := q.LaunchRecorded(ctx, prior.ID); err != nil || n != 0 {
		t.Fatal("upgrade inferred a launch for a pending intent", err)
	}
	if _, err := q.GetLaunch(ctx, prior.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("unexpected envelope after upgrade", err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM launch").Scan(&count); err != nil || count != 0 {
		t.Fatal("launch history must start empty", err)
	}
}

func TestLaunchSchemaLossRejectsReopen(t *testing.T) {
	for name, ddl := range map[string]string{
		"missing table":          "DROP TABLE launch",
		"missing envelope":       "ALTER TABLE launch DROP COLUMN envelope",
		"missing deployment key": "ALTER TABLE launch RENAME COLUMN deployment_id TO misplaced",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, dir := t.Context(), privateDir(t)
			s := mustOpen(t, dir)
			if _, err := s.db.ExecContext(ctx, ddl); err != nil {
				t.Fatal(err)
			}
			if err := s.Shutdown(ctx); err != nil {
				t.Fatal(err)
			}
			db, err := Open(ctx, dir)
			if db != nil {
				_ = db.Close()
			}
			if db != nil || !errors.Is(err, ErrState) {
				t.Fatal("incomplete launch ledger accepted", err)
			}
		})
	}
}

// These tests insert opaque, unsigned bytes directly into SQLite. They
// exercise persistence and placement invariants only. Nothing here issues
// an activation or serves as evidence that an owner authorized one.
func TestLaunchSQLBoundsAndFirstEnvelopeWins(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	i, err := s.BeginIntent(ctx, "cli", "request", [32]byte{1}, testApproval)
	if err != nil {
		t.Fatal(err)
	}
	q := statedb.New(s.db)
	for _, bad := range []statedb.RecordLaunchParams{
		{DeploymentID: "dep-00000000000000000000000000000000", Envelope: []byte{1}},
		{DeploymentID: i.ID, Envelope: nil},
		{DeploymentID: i.ID, Envelope: []byte{}},
		{DeploymentID: i.ID, Envelope: make([]byte, 4097)},
	} {
		if err := q.RecordLaunch(ctx, bad); err == nil {
			t.Fatal("invalid launch row accepted")
		}
	}
	if _, err := s.db.ExecContext(ctx, "INSERT INTO launch(deployment_id, envelope) VALUES (?, 'text')", i.ID); err == nil {
		t.Fatal("launch envelope accepted as text")
	}
	if n, err := q.LaunchRecorded(ctx, i.ID); err != nil || n != 0 {
		t.Fatal("failed writes left a launch row", err)
	}
	envelope := bytes.Repeat([]byte{0x42}, 4096)
	for _, raw := range [][]byte{envelope, envelope, {0xff}} {
		if err := q.RecordLaunch(ctx, statedb.RecordLaunchParams{DeploymentID: i.ID, Envelope: raw}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	q = statedb.New(s.db)
	if n, err := q.LaunchRecorded(ctx, i.ID); err != nil || n != 1 || !s.Recovered() {
		t.Fatal("lost recorded launch during recovery", err)
	}
	if got, err := q.GetLaunch(ctx, i.ID); err != nil || !bytes.Equal(got, envelope) {
		t.Fatal("replaced or truncated the first envelope", err)
	}
}

func TestLaunchFreezesLeaseMembershipAcrossRestart(t *testing.T) {
	ctx, dir := t.Context(), privateDir(t)
	s := mustOpen(t, dir)
	i, err := s.BeginIntent(ctx, "cli", "request", [32]byte{1}, testApproval)
	if err != nil {
		t.Fatal(err)
	}
	key := LeaseIntent{Caller: "cli", Deployment: i.ID, LeaseID: "linked", PlanDigest: i.Digest}
	pending, fresh := key, key
	pending.LeaseID, fresh.LeaseID = "staged", "new"
	proposal, receipt := []byte("fixture proposal"), []byte("fixture receipt")
	for _, k := range []LeaseIntent{key, pending} {
		if _, _, err := s.StageLease(ctx, k, proposal); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ConfirmLease(ctx, key, proposal, receipt); err != nil {
		t.Fatal(err)
	}
	before, err := s.InspectIntent(ctx, key.Caller, i.ID)
	if err != nil || before.Phase != IntentPending || before.Revision != 2 {
		t.Fatal("unexpected pre-launch state", err)
	}
	evidence := statedb.RecordLaunchParams{DeploymentID: i.ID, Envelope: []byte{1}}
	if err := statedb.New(s.db).RecordLaunch(ctx, evidence); err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if _, err := s.LinkLease(ctx, key.Caller, i.ID, "extra"); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("linked a new lease after launch", err)
	}
	if _, _, err := s.StageLease(ctx, fresh, proposal); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("staged a new lease after launch", err)
	}
	if _, _, err := s.StageLease(ctx, fresh, nil); !errors.Is(err, ErrIntentMissing) {
		t.Fatal("rejected proposal was persisted", err)
	}
	if err := s.ConfirmLease(ctx, pending, proposal, receipt); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("late receipt changed membership", err)
	}
	if raw, ack, err := s.StageLease(ctx, pending, nil); err != nil || !bytes.Equal(raw, proposal) || len(ack) != 0 {
		t.Fatal("late receipt changed the staged proposal", err)
	}
	for _, raw := range [][]byte{nil, proposal} {
		got, ack, err := s.StageLease(ctx, key, raw)
		if err != nil || !bytes.Equal(got, proposal) || !bytes.Equal(ack, receipt) {
			t.Fatal("cannot read the original reservation", err)
		}
	}
	if err := s.ConfirmLease(ctx, key, proposal, receipt); err != nil {
		t.Fatal("cannot replay original confirmation", err)
	}
	if got, err := s.LinkLease(ctx, key.Caller, i.ID, key.LeaseID); err != nil || !reflect.DeepEqual(got, before) {
		t.Fatal("idempotent link changed the original deployment", err)
	}
	if got, err := s.LookupIntent(ctx, key.Caller, "request", i.Digest); err != nil || !reflect.DeepEqual(got, before) {
		t.Fatal("frozen placement changed intent", err)
	}
	// A recorded launch affects only its own deployment.
	other, err := s.BeginIntent(ctx, key.Caller, "other", [32]byte{2}, otherApproval)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LinkLease(ctx, key.Caller, other.ID, "extra"); err != nil {
		t.Fatal("unrelated placement blocked", err)
	}
	cancelled := before
	cancelled.Revision++
	cancelled.Phase = IntentCancelled
	for range 2 {
		if got, err := s.CancelIntent(ctx, key.Caller, i.ID); err != nil || !reflect.DeepEqual(got, cancelled) {
			t.Fatal("cancellation lost or changed placement", err)
		}
	}
	if raw, err := statedb.New(s.db).GetLaunch(ctx, i.ID); err != nil || !bytes.Equal(raw, evidence.Envelope) {
		t.Fatal("cancellation erased launch history", err)
	}
}
