package release

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"
)

func TestCheckChangeComponentHistory(t *testing.T) {
	// Same-sized components keep the decision dependent on the signed digest.
	next := func(prev fixture, version byte) fixture {
		prev.data = bytes.Clone(prev.data)
		prev.data[8] = version
		return successor(t, prev)
	}
	first := makeFixture(t, 64)
	second := next(first, 1)
	third := next(second, 2)
	current := successor(t, third)
	prior := [][]byte{first.envelope, second.envelope, third.envelope, current.envelope}
	none := [32]byte{}
	for _, tc := range []struct {
		name    string
		version byte
		want    ChangeKind
		target  [32]byte
	}{
		{"renewal", 2, Renewal, none},
		{"update", 3, Update, none},
		{"rollback to genesis", first.data[8], Rollback, first.pin.Digest},
		{"rollback to intermediate release", 1, Rollback, second.pin.Digest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := next(current, tc.version)
			head := f.verified(t)
			now := time.Unix(head.Issued(), 0)
			h, err := VerifyHistory(t.Context(), f.plan, head, first.pin.Digest, prior, now)
			must(t, err)
			for range 2 {
				got, err := h.CheckChange(head, current.pin.Digest, tc.target, now)
				must(t, err)
				if got != tc.want {
					t.Fatalf("got %v, want %v", got, tc.want)
				}
			}
			for _, target := range [][32]byte{
				none, first.pin.Digest, second.pin.Digest, third.pin.Digest,
				current.pin.Digest, head.Pin().Digest, head.Component(),
			} {
				if target != tc.target {
					_, err := h.CheckChange(head, current.pin.Digest, target, now)
					invalid(t, err)
				}
			}
		})
	}
}

func TestCheckChangeRequiresLiveDirectSuccessor(t *testing.T) {
	first := makeFixture(t, 64)
	current := successor(t, first)
	f := successor(t, current)
	head := f.verified(t)
	now := time.Unix(head.Issued(), 0)
	prior := [][]byte{first.envelope, current.envelope}
	h, err := VerifyHistory(t.Context(), f.plan, head, first.pin.Digest, prior, now)
	must(t, err)
	denyChange := func(history History, candidate Verified, pin [32]byte, at time.Time) {
		t.Helper()
		_, err := history.CheckChange(candidate, pin, [32]byte{}, at)
		invalid(t, err)
	}
	for _, pin := range [][32]byte{{}, first.pin.Digest, head.Pin().Digest, current.record.Component} {
		denyChange(h, head, pin, now)
	}
	denyChange(h, head, current.pin.Digest, now.Add(-time.Nanosecond))
	denyChange(h, head, current.pin.Digest, time.Unix(head.Expires(), 0))
	denyChange(History{}, head, current.pin.Digest, now)
	denyChange(h, Verified{}, current.pin.Digest, now)
	f.review.Evidence[0] ^= 1
	f.approve(t)
	denyChange(h, f.verified(t), current.pin.Digest, now)
}

func TestCheckChangeRequiresCompatibleStartPermission(t *testing.T) {
	first := makeFixture(t, 64)
	first.plan.Author.RequestableEffects = []string{"build", "propose-release"}
	first.approve(t)
	f := successor(t, first)
	now := time.Unix(f.review.Issued, 0)
	prior := [][]byte{first.envelope}
	head := f.verified(t)
	h, err := VerifyHistory(t.Context(), f.plan, head, first.pin.Digest, prior, now)
	must(t, err)
	_, err = h.CheckChange(head, first.pin.Digest, [32]byte{}, now)
	invalid(t, err)

	f.plan.Author.RequestableEffects = []string{"build", "propose-release", "start-service"}
	f.approve(t)
	_, err = VerifyHistory(t.Context(), f.plan, f.verified(t), first.pin.Digest, prior, now)
	invalid(t, err)
}

func TestChangeHistoryRejectsIncompatibleInterface(t *testing.T) {
	first := makeFixture(t, 64)
	first.record.World[0] ^= 1
	raw := canonical(t, first.record)
	first.pin.Digest = sha256.Sum256(raw)
	f := successor(t, first)
	prior := [][]byte{seal(t, first.key, raw)}
	_, err := VerifyHistory(t.Context(), f.plan, f.verified(t), first.pin.Digest, prior, time.Unix(f.review.Issued, 0))
	invalid(t, err)
}
