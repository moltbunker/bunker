//go:build darwin || linux

package storage

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestWasmCandidateBeforeExecution(t *testing.T) {
	ctx := t.Context()
	db := mustOpen(t, privateDir(t))
	p := signedRelease(t, 1, [32]byte{}, 1, 1).Pin()
	p.Network = "wasm"
	next := p
	next.Generation++
	next.Digest = sha256.Sum256([]byte("next"))
	genesis := [32]byte{}
	if db.CheckWasmCandidate(ctx, p, genesis) != nil || db.CheckWasmCandidate(ctx, next, p.Digest) == nil {
		t.Fatal("genesis")
	}
	if err := db.updateRelease(ctx, p, genesis, false, nil); err != nil {
		t.Fatal(err)
	}
	if db.CheckWasmCandidate(ctx, p, genesis) != nil || db.CheckWasmCandidate(ctx, next, p.Digest) != nil {
		t.Fatal("retry or successor")
	}
	fork := p
	fork.Digest = next.Digest
	if db.CheckWasmCandidate(ctx, fork, genesis) == nil || db.CheckWasmCandidate(ctx, next, [32]byte{1}) == nil {
		t.Fatal("admitted a fork")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(db.CheckWasmCandidate(stopped, p, genesis), context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	if err := db.updateRelease(ctx, next, p.Digest, false, nil); err != nil {
		t.Fatal(err)
	}
	if db.CheckWasmCandidate(ctx, p, genesis) == nil {
		t.Fatal("stale generation")
	}
	if err := db.RevokeRelease(ctx, next); err != nil {
		t.Fatal(err)
	}
	if db.CheckWasmCandidate(ctx, next, p.Digest) == nil {
		t.Fatal("revoked generation")
	}
}
