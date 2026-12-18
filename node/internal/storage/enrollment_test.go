package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"bunker.local/node/internal/testkit"
)

func refuseProfile(t *testing.T, dir string, reason error) {
	t.Helper()
	s, err := Open(t.Context(), dir)
	if s != nil {
		_ = s.Close()
		t.Fatal("opened an inconsistent profile")
	}
	if !errors.Is(err, reason) {
		t.Fatalf("unexpected refusal: %v", err)
	}
}

func TestEnrollmentProtectsLedger(t *testing.T) {
	ctx := t.Context()
	dir := privateDir(t)
	pin := testkit.NewSigner(t).Public
	s := mustOpen(t, dir)
	if err := s.BindPeer(ctx, pin); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("disposable proposal"))
	intent, err := s.BeginIntent(ctx, "cli", "first", digest, testApproval)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, stateFile)
	saved := path + ".saved"
	if err := os.Rename(path, saved); err != nil {
		t.Fatal(err)
	}
	refuseProfile(t, dir, ErrState)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("silently provisioned new ledger")
	}
	if err := os.Rename(saved, path); err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if s.Generation() != 2 || s.Recovered() {
		t.Fatal("refusal changed the saved generation")
	}
	if got, err := s.PeerPin(ctx); err != nil || !bytes.Equal(got, pin) {
		t.Fatal("lost prior peer")
	}
	if err := s.BindPeer(ctx, pin); err != nil {
		t.Fatal("same peer could not bind again")
	}
	if got, err := s.LookupIntent(ctx, "cli", "first", digest); err != nil || got.ID != intent.ID {
		t.Fatal("lost prior intent")
	}
	if _, err := s.BeginIntent(ctx, "cli", "second", digest, testApproval); !errors.Is(err, ErrIntentConflict) {
		t.Fatal("reused a consumed approval")
	}
}

func TestEnrollmentRejectsMissingOrReplacedPin(t *testing.T) {
	for _, change := range []string{"clean", "dirty", "other", "initial"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			dir := privateDir(t)
			s := mustOpen(t, dir)
			if err := s.BindPeer(ctx, testkit.NewSigner(t).Public); err != nil {
				t.Fatal(err)
			}
			var err error
			switch change {
			case "other":
				_, err = s.db.ExecContext(ctx, "UPDATE peer_pin SET public_key=?", []byte(testkit.NewSigner(t).Public))
			case "initial":
				_, err = s.db.ExecContext(ctx, "UPDATE lifecycle SET generation=0, clean=1")
			default:
				_, err = s.db.ExecContext(ctx, "DELETE FROM peer_pin")
			}
			if err != nil {
				t.Fatal(err)
			}
			if change == "clean" {
				err = s.Shutdown(ctx)
			} else {
				err = s.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			refuseProfile(t, dir, ErrState)
		})
	}
}

func TestPreviousEnrollmentEvidence(t *testing.T) {
	for _, name := range []string{"control-cli.key", "control-desktop.key", "control.sock"} {
		t.Run(name, func(t *testing.T) {
			dir := privateDir(t)
			if err := os.Symlink(filepath.Join(dir, "absent"), filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
			refuseProfile(t, dir, ErrState)
			if _, err := os.Lstat(filepath.Join(dir, stateFile)); !os.IsNotExist(err) {
				t.Fatal("provisioned database in previously enrolled profile")
			}
		})
	}
}

func TestEnrollmentNeverFollowsLink(t *testing.T) {
	dir := privateDir(t)
	other := filepath.Join(privateDir(t), "unrelated")
	if err := os.WriteFile(other, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(dir, enrollmentFile)); err != nil {
		t.Fatal(err)
	}
	refuseProfile(t, dir, ErrUnsafe)
	if b, err := os.ReadFile(other); err != nil || string(b) != "unchanged" {
		t.Fatal("unrelated file modified")
	}
}
