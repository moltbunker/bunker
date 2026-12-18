//go:build darwin || linux

package appclient

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/routing"
)

func TestWatchDecisionDuringRead(t *testing.T) {
	g, cfg := signedReaderSchedule(t, 0, false)
	reader := &Reader{grant: g, guard: &readerGuard{}, status: routing.ReaderStatus{Seeds: 7}}
	reader.probes[0].retryAfter = time.Now().Add(time.Minute)
	targets := reader.preferred(cfg.Seeds)
	if len(targets) != 3 || !slices.Equal(targets[2].PublicKey, cfg.Seeds[0].PublicKey) {
		t.Fatal("temporary deferral removed a fallback")
	}
	pins := &handoverPins{g: g}
	var read routing.ReadObservation
	calls := 0
	send := func(ctx context.Context, _ p2p.Contact, _ p2p.PaperRequest, authorize func(context.Context) error) ([]byte, error) {
		calls++
		if err := authorize(ctx); err != nil {
			t.Fatal(err)
		}
		if calls == 1 {
			reader.guard.excluded.Or(2)
			return []byte("late"), nil
		}
		return []byte("accepted"), nil
	}
	out, err := dispatch(t.Context(), pins, g, reader.guard, targets, "document", []byte("p002"), send, &read)
	if err != nil || string(out) != "accepted" || read.Responder != 3 || calls != 2 {
		t.Fatal("did not retry concurrent exclusion", read, err)
	}
	reader.guard.excluded.Or(4)
	if !errors.Is(reader.complete(t.Context(), read, nil), routing.ErrInvalid) {
		t.Fatal("exclusion before completion ignored")
	}
	if len(reader.preferred(cfg.Seeds)) != 1 {
		t.Fatal("remaining fallback disappeared")
	}
	reader.guard.excluded.Or(1)
	snap := reader.snapshot()
	if len(reader.preferred(cfg.Seeds)) != 0 || snap.Reader.Quarantined != 7 || snap.Reader.Deferred != 0 || snap.Reader.Last.Responder != 0 || snap.Eligible != 7 {
		t.Fatal("mixed signed eligibility with local decisions")
	}
}

func TestWatchReaderRefusesUnknownProof(t *testing.T) {
	ctx := t.Context()
	g, cfg := signedReaderSchedule(t, 0, false)
	h, db := readerTestHost(t, cfg)
	r, err := OpenReader(ctx, h, db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := EncodeWatch(g.Digest(), 2, g.Members()[1].Slot.Provider, &routing.Conflict{})
	if err != nil {
		t.Fatal(err)
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(r.AcceptWatch(stopped, raw), context.Canceled) {
		t.Fatal("cancel not honored")
	}
	before := h.Stats()
	for _, bad := range [][]byte{raw, nil, append(raw, 0), make([]byte, p2p.MaxWatchBytes+1)} {
		if r.AcceptWatch(ctx, bad) == nil {
			t.Fatal("invalid report accepted")
		}
	}
	if r.guard.excluded.Load() != 0 || h.Stats() != before {
		t.Fatal("invalid proof changed routing or made a connection")
	}
}
