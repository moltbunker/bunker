package storage

import (
	"bytes"
	"errors"
	"testing"
)

func TestWalletJournalBoundaries(t *testing.T) {
	dir := privateDir(t)
	ctx := t.Context()
	s, err := OpenWalletSimulation(ctx, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Append(ctx, 1, []byte("first")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		revision uint64
		data     []byte
	}{
		{0, []byte("zero")}, {1, []byte("duplicate")}, {2049, []byte("unbounded")}, {2, nil}, {2, make([]byte, 2049)},
	} {
		if err := s.Append(ctx, tc.revision, tc.data); err == nil {
			t.Fatalf("invalid revision %d with %d bytes", tc.revision, len(tc.data))
		}
	}
	if err := s.Append(ctx, 2, []byte("second")); err != nil {
		t.Fatal(err)
	}
	var events []string
	if err := s.Replay(ctx, func(data []byte) error {
		events = append(events, string(data))
		return nil
	}); err != nil || len(events) != 2 || events[0] != "first" || events[1] != "second" {
		t.Fatalf("replayed events: %v %v", events, err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE simulated_wallet SET checksum=? WHERE revision=2", make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err := s.Replay(ctx, func(data []byte) error {
		if !bytes.Equal(data, []byte("first")) {
			t.Fatal("exposed corrupt entry")
		}
		return nil
	}); !errors.Is(err, ErrState) {
		t.Fatalf("unchecked data: %v", err)
	}
}

func TestWalletJournalGap(t *testing.T) {
	dir := privateDir(t)
	ctx := t.Context()
	s, err := OpenWalletSimulation(ctx, dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Append(ctx, 2, []byte("after missing event")); err != nil {
		t.Fatal(err)
	}
	if err := s.Replay(ctx, func([]byte) error {
		t.Fatal("applied event after missing revision")
		return nil
	}); !errors.Is(err, ErrState) {
		t.Fatalf("unchecked gap: %v", err)
	}
}

func TestWalletCannotAdoptExistingNode(t *testing.T) {
	dir := privateDir(t)
	s := mustOpen(t, dir)
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, create := range []bool{false, true} {
		if _, err := OpenWalletSimulation(t.Context(), dir, create); !errors.Is(err, ErrState) {
			t.Fatalf("adopted ordinary profile: %v", err)
		}
	}
	r := mustOpen(t, dir)
	defer r.Close()
	if r.Generation() != s.Generation()+1 || r.Recovered() {
		t.Fatal("changed ordinary profile")
	}
}
