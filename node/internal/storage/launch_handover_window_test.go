//go:build darwin || linux

package storage

import (
	"bytes"
	"database/sql"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage/statedb"
)

func TestPrepareHandoverRequiresUsableIntervals(t *testing.T) {
	for _, bound := range []string{"proof expiry", "handover", "standby expiry"} {
		t.Run(bound, func(t *testing.T) {
			ctx := t.Context()
			var cut time.Time
			switch bound {
			case "handover":
				cut = time.Now().Add(6 * time.Second)
			case "standby expiry":
				// The fixture release expires at the second containing
				// now + 590s. Leave D less time than A's proof window.
				cut = time.Now().Add(585 * time.Second)
			}
			s, r, review := standbyReview(t, cut)
			plan, _, err := review.Proposal()
			if err != nil {
				t.Fatal(err)
			}
			h := plan.Members[3].Slot.StartsMS
			initial := time.UnixMilli(review.ValidUntilMS()).Sub(time.UnixMilli(plan.IssuedMS))
			standby := time.UnixMilli(plan.ExpiresMS).Sub(time.UnixMilli(h))
			if bound == "handover" && review.ValidUntilMS() != h ||
				bound == "proof expiry" && review.ValidUntilMS() >= h ||
				(standby < initial) != (bound == "standby expiry") {
				t.Fatal("fixture did not isolate the requested bound")
			}
			limit := min(initial, standby) / 2
			if limit <= time.Millisecond || !review.Fresh(time.Now().Add(limit+time.Millisecond)) {
				t.Fatal("fixture already outside the ordinary freshness check")
			}
			clock := stagingClock(t, s)
			q := statedb.New(s.db)
			prepare := func(skew time.Duration) ([]byte, error) {
				return s.PrepareHandover(ctx, r.caller, review, r.activation, skew)
			}
			for _, tc := range []struct {
				skew time.Duration
				want error
			}{
				{-time.Millisecond, ErrIntentInvalid}, {0, ErrIntentInvalid}, {24*time.Hour + 1, ErrIntentInvalid},
				{limit, routing.ErrInvalid}, {limit + time.Millisecond, routing.ErrInvalid},
			} {
				if packet, err := prepare(tc.skew); !errors.Is(err, tc.want) || packet != nil {
					t.Fatalf("skew %v permitted an unusable packet or returned the wrong error %v", tc.skew, err)
				}
				if _, err := q.GetLaunchProposal(ctx, r.deployment); !errors.Is(err, sql.ErrNoRows) || stagingClock(t, s) != clock {
					t.Fatal("denied handover wrote a proposal or advanced the clock", err)
				}
			}
			packet, err := prepare(limit - time.Millisecond)
			if err != nil || !bytes.Equal(packet, review.Packet()) {
				t.Fatal("valid strict interval denied", err)
			}
			if packet, err := prepare(limit); !errors.Is(err, routing.ErrInvalid) || packet != nil {
				t.Fatal("retry bypassed stricter bound", err)
			}
			if retry, err := prepare(r.skew); err != nil || !bytes.Equal(retry, packet) {
				t.Fatal("lost original packet", err)
			}
		})
	}
}
