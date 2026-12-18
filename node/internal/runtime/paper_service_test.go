package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	wire "bunker.local/node/internal/rpc/workerv1"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/settings"
)

func TestPaperAdmissionRefusals(t *testing.T) {
	dir := scratch(t)
	limits := settings.Limits{MaxJobs: 1, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes}
	capacity, err := scheduler.New(limits)
	if err != nil {
		t.Fatal(err)
	}
	pin := strings.Repeat("a", 64)
	for _, bad := range []string{"", strings.Repeat("A", 64), strings.Repeat("0", 64), strings.Repeat("z", 64), pin + "00"} {
		if s, err := OpenPaper(t.Context(), dir, bad, limits, capacity); s != nil || !errors.Is(err, ErrInvocation) {
			t.Fatal("accepted malformed fingerprint")
		}
	}
	for _, bad := range []settings.Limits{
		{MaxJobs: 0, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes},
		{MaxJobs: 1, MemoryBytes: workerReservation - 1, StorageBytes: maxBinaryBytes},
		{MaxJobs: 1, MemoryBytes: workerReservation, StorageBytes: maxBinaryBytes - 1},
	} {
		if _, err := OpenPaper(t.Context(), dir, pin, bad, capacity); !errors.Is(err, ErrInvocation) {
			t.Fatal("accepted insufficient local limits")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := OpenPaper(ctx, dir, pin, limits, capacity); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled installation attempted")
	}
	path := filepath.Join(dir, "paper")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "bunker-worker"), []byte("never execute"), 0500); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "paper-index.component.wasm"), []byte("wrong component"), 0400); err != nil {
		t.Fatal(err)
	}
	want := ErrExecutable
	if !launchChecksSupported {
		want = ErrIsolation
	}
	if _, err := OpenPaper(t.Context(), dir, pin, limits, capacity); !errors.Is(err, want) {
		t.Fatal("invalid installation did not fail at the expected stage", err)
	}
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPaper(t.Context(), dir, pin, limits, capacity); !errors.Is(err, ErrIsolation) {
		t.Fatal("public installation directory accepted")
	}
	if entries, err := os.ReadDir(path); err != nil || len(entries) != 2 {
		t.Fatal("failed admission staged a worker")
	}
}

func TestPaperFileSafety(t *testing.T) {
	dir := scratch(t)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	path := filepath.Join(dir, "worker")
	if err := os.WriteFile(path, []byte("fixture"), 0500); err != nil {
		t.Fatal(err)
	}
	f, err := installedFile(root, "worker", 0500, 7)
	if !launchChecksSupported {
		if f != nil || !errors.Is(err, ErrExecutable) {
			t.Fatal("opened a private file without ACL checks", err)
		}
		return
	}
	if err != nil {
		t.Fatal("rejected private fixture")
	}
	f.Close()
	if err := os.Symlink(path, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	refuse := func(name string, mode os.FileMode, max int64) {
		t.Helper()
		if f, err := installedFile(root, name, mode, max); f != nil || !errors.Is(err, ErrExecutable) {
			if f != nil {
				f.Close()
			}
			t.Fatal("accepted unsafe installation", name)
		}
	}
	refuse("alias", 0500, 7)
	refuse("worker", 0400, 7)
	refuse("worker", 0500, 6)
	refuse(".", 0500, 7)
	if err := os.Link(path, filepath.Join(dir, "copy")); err != nil {
		t.Fatal(err)
	}
	refuse("worker", 0500, 7)
	refuse("copy", 0500, 7)
}

func TestPaperSlotAndInputCeilings(t *testing.T) {
	s := paperService{slots: make(chan struct{}, 2)}
	s.slots <- struct{}{}
	s.slots <- struct{}{}
	if result, err := s.Query(t.Context(), "search", nil); result != nil || !errors.Is(err, paper.ErrBusy) {
		t.Fatal("capacity ignored")
	}
	if result, err := s.Query(t.Context(), "file", nil); result != nil || !errors.Is(err, paper.ErrInput) {
		t.Fatal("unknown route accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := s.Query(ctx, "document", []byte("p002")); result != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled request admitted")
	}
}

func TestPaperTerminalOutcomes(t *testing.T) {
	for _, tc := range []struct {
		failure wire.Failure
		route   string
		want    error
	}{
		{wire.Failure_FAILURE_UNSPECIFIED, "search", ErrProtocol},
		{wire.Failure_FAILURE_UNSUPPORTED, "search", ErrProtocol},
		{wire.Failure_FAILURE_UNSUPPORTED, "document", paper.ErrMissing},
		{wire.Failure_FAILURE_MALFORMED, "document", paper.ErrInput},
		{wire.Failure_FAILURE_LIMIT, "search", paper.ErrBusy},
		{wire.Failure_FAILURE_TEMPORARY, "search", paper.ErrBusy},
		{wire.Failure_FAILURE_INVALID_ARTIFACT, "search", ErrWorker},
		{wire.Failure_FAILURE_TRAP, "search", ErrWorker},
	} {
		result := &wire.Result{Outcome: &wire.Result_Failure{Failure: tc.failure}}
		if reply, err := paperReply(tc.route, result); reply != nil || !errors.Is(err, tc.want) {
			t.Fatalf("unexpected failure mapping for %v", tc.failure)
		}
	}
	d := &wire.Decision{Reply: []byte{}}
	result := &wire.Result{Outcome: &wire.Result_Decision{Decision: d}}
	if reply, err := paperReply("search", result); err != nil || reply == nil || len(reply) != 0 {
		t.Fatal("empty search response lost")
	}
	d.NextState = []byte{}
	if reply, err := paperReply("search", result); reply != nil || !errors.Is(err, ErrProtocol) {
		t.Fatal("read-only paper service accepted a write")
	}
}
