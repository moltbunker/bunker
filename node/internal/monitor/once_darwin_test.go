package monitor

import (
	"context"
	"errors"
	"testing"
	"time"

	"bunker.local/node/internal/scheduler"
)

func TestSampleOnceDarwinObservation(t *testing.T) {
	s := testCapacity(t)
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	var o observer
	baseline := testCapacity(t).Update(o.sample(ctx, dir))
	cancel()
	for range 2 {
		err := SampleOnce(t.Context(), dir, s)
		if errors.Is(err, scheduler.ErrSample) && errors.Is(baseline, scheduler.ErrSample) {
			// A sandbox can deny memory or power telemetry. In this case only
			// the failed refresh and admission withdrawal have been exercised.
			requireWithdrawn(t, s)
			t.Log("incomplete host telemetry, admission withdrawn")
			continue
		}
		if err != nil || !s.ActiveHealth().Fresh {
			t.Fatal("host observation failed", err)
		}
		t.Log("complete host telemetry, admission reason", s.Stats().Reason)
	}
}
