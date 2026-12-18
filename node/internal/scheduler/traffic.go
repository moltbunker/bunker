package scheduler

import (
	"context"
	"time"
)

// Bound memory independently of packet count. Each bucket expires a full
// second after its last charge. Rounding is conservative by at most 31.25 ms.
const slicesPerSecond = 32

type charge struct {
	last  time.Time
	bytes uint64
}

type window [slicesPerSecond + 1]charge

func (w *window) fits(now time.Time, limit, n uint64) bool {
	for _, b := range w {
		if b.bytes == 0 || now.Sub(b.last) >= time.Second {
			continue
		}
		if b.bytes > limit {
			return false
		}
		limit -= b.bytes
	}
	return n <= limit
}

func (w *window) add(now time.Time, index int, n uint64) {
	b := &w[index]
	if now.Sub(b.last) >= time.Second {
		b.bytes = 0
	}
	b.last = now
	b.bytes += n
}

// ConsumeTraffic charges permitted bytes before submission to a transport.
// Failed sends are not refunded. The shared node window survives job churn.
// The caller remains responsible for authorization and actual byte metering.
func (r *Reservation) ConsumeTraffic(ctx context.Context, n uint64) error {
	if r == nil || r.s == nil {
		return ErrReleased
	}
	if ctx == nil || n == 0 {
		return ErrTraffic
	}
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.jobs[r.job.ID] != r || r.ctx.Err() != nil {
		return ErrReleased
	}
	now := s.tick()
	if !s.fresh {
		return ErrSample
	}
	if s.pauseReason() != "" {
		return ErrPaused
	}
	if !r.traffic.fits(now, r.job.TrafficBytesPerSecond, n) ||
		!s.traffic.fits(now, s.limits.TrafficBytesPerSecond, n) {
		return ErrTraffic
	}
	index := int((now.Sub(s.epoch) / (time.Second / slicesPerSecond)) % time.Duration(len(s.traffic)))
	r.traffic.add(now, index, n)
	s.traffic.add(now, index, n)
	return nil
}
