//go:build darwin || linux

package routing_test

import (
	"testing"
	"time"

	"bunker.local/node/internal/routing"
)

func TestAvailabilitySignedWindows(t *testing.T) {
	v, s, _ := handoverFixture(t)
	digest, signed := handoverApproval(t, s)
	const e = 40
	g, err := routing.RecoverWithSkew(t.Context(), v, digest, signed, time.UnixMilli(s.IssuedMS+e), e*time.Millisecond)
	must(t, err)
	end := s.ExpiresMS
	for _, tc := range []struct {
		wall, estimate int64
		window         routing.WindowState
		mask           uint32
	}{
		{s.IssuedMS + e, s.IssuedMS + e - 1, routing.WindowBeforeStart, 0},
		{s.IssuedMS + e, s.IssuedMS + e, routing.WindowEligible, 7},
		{cutMS - e - 1, cutMS - e - 1, routing.WindowEligible, 7},
		{cutMS - e, cutMS - e - 1, routing.WindowEligible, 6},
		{cutMS + e - 1, cutMS + e, routing.WindowEligible, 6},
		{cutMS + e, cutMS + e, routing.WindowEligible, 14},
		{end - e - 1, end - e - 1, routing.WindowEligible, 14},
		{end - e - 1, end - e, routing.WindowCutoff, 0},
		{end + e, end + e - 1, routing.WindowCutoff, 0},
		{end + e + 1, end + e, routing.WindowExpired, 0},
		{end + e + 1, end, routing.WindowClockLost, 0},
	} {
		for range 2 {
			w, est := time.UnixMilli(tc.wall), time.UnixMilli(tc.estimate)
			got := routing.DescribeAvailability(g, w, est, true)
			if got.Window != tc.window || got.Eligible != tc.mask || got.Release != s.Release.Digest || got.Activation != digest ||
				got.HandoverMS != cutMS || got.IssuedMS != s.IssuedMS || got.ExpiresMS != end || got.ClockErrorMS != e ||
				got.Reader != nil || got.Standby != nil {
				t.Fatalf("incorrect window or members for %+v", tc)
			}
			if got.Window != routing.WindowClockLost {
				if got.ObservedMS != tc.wall || got.EstimateMS != tc.estimate {
					t.Fatal("clock estimates transposed")
				}
				for i, m := range g.Members() {
					if (got.Eligible&(1<<i) != 0) != (g.Check(m, w) == nil && g.Check(m, est) == nil) {
						t.Fatal("wrong member", i)
					}
				}
			}
			lost := routing.DescribeAvailability(g, w, est, false)
			if lost.Window != routing.WindowClockLost || lost.Eligible != 0 || lost.ObservedMS != 0 || lost.EstimateMS != 0 {
				t.Fatal("lost clock supplied active claims")
			}
			tc.wall, tc.estimate = tc.estimate, tc.wall
		}
	}
	if routing.DescribeAvailability(routing.Grant{}, time.Now(), time.Now(), true) != (routing.Availability{}) {
		t.Fatal("zero grant reported availability")
	}
}
