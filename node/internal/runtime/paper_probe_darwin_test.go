//go:build integration && darwin && cgo

package runtime

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime/paper"
	"bunker.local/node/internal/scheduler"
)

func TestPaperProbeLivePinAndAdmission(t *testing.T) {
	data, err := os.ReadFile(localFile(t, "target/paper-index.component.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	s := testCapacity(t)
	// Intentionally unpinned worker. Only the valid, unexpired reference
	// bytes should reach the supervisor's executable verification.
	p := NewPaperProbe(localFile(t, "target/debug/bunker-worker"), [32]byte{}, scratch(t), s)
	refuse := func(v release.Verified, input []byte, want error) {
		t.Helper()
		got, err := p.Check(t.Context(), s, v, input)
		if got != nil || !errors.Is(err, want) {
			t.Fatalf("returned %v, want %v", err, want)
		}
		verifyReaped(t, &p.worker, s)
	}
	now := time.Now()
	v := probeRelease(t, data, now)
	for _, at := range []time.Time{now.Add(-time.Hour), now.Add(time.Hour)} {
		refuse(probeRelease(t, data, at), data, release.ErrInvalid)
	}
	altered := bytes.Clone(data)
	altered[len(altered)-1] ^= 1
	refuse(v, altered, release.ErrInvalid)
	refuse(v, data[1:], release.ErrInvalid)
	for range cap(p.slots) {
		p.slots <- struct{}{}
	}
	refuse(v, data, paper.ErrBusy)
	for range cap(p.slots) {
		<-p.slots
	}
	refuse(v, data, ErrExecutable)
	s.Drain()
	refuse(v, data, scheduler.ErrPaused)
	if len(p.slots) != 0 {
		t.Fatal("failed launch retained a probe slot")
	}
}
