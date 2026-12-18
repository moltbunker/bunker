package scheduler

import (
	"testing"
	"time"

	"bunker.local/node/internal/settings"
)

func TestRemainingTracksReservationsHeadroomAndTelemetry(t *testing.T) {
	l := limits()
	l.ShutdownMS = 5000
	s, c := ready(t, l)
	frozen := func() {
		t.Helper()
		if got, end := s.Remaining(); got != (settings.Limits{}) || !end.IsZero() {
			t.Fatalf("advertised while unavailable: %#v %v", got, end)
		}
	}
	r := reserve(t, s, job("a"))
	c.Advance(time.Second)
	p := sample(c)
	p.FreeMemoryBytes = ControlMemoryBytes + 7<<20
	p.FreeDiskBytes = ControlDiskBytes + 9<<20
	if err := s.Update(p); err != nil {
		t.Fatal(err)
	}
	want := settings.Limits{MaxJobs: 7, MemoryBytes: 5 << 20, StorageBytes: 6 << 20, TrafficBytesPerSecond: 56}
	if got, end := s.Remaining(); got != want || !end.Equal(c.Now().Add(SampleTTL)) {
		t.Fatal(got, end)
	}
	r.Release()
	c.Advance(SampleTTL)
	frozen()
	p = sample(c)
	p.OnBattery = true
	if err := s.Update(p); err != nil {
		t.Fatal(err)
	}
	frozen()
	c.Advance(time.Second)
	if err := s.Update(sample(c)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Remaining(); got != limits() {
		t.Fatal(got)
	}
	s.Drain()
	frozen()
}
