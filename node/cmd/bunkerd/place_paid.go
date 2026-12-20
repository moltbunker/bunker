//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"bunker.local/node/internal/monitor"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/rpc"
	"bunker.local/node/internal/settlement"
)

const paidTermFile = "paid-term.cbor"

var errPaidElapsed = errors.New("the local prepaid deadline has elapsed")

// The placing daemon verifies the escrow and its transaction receipts. A
// provider accepts the resulting ceiling only over the original requester's
// authenticated placement channel, with the owner's signed activation.
// Disconnected providers rely on their local clock. A later chain time jump
// cannot reach them until they reconnect. No network grace period is added.
type paidTerm struct {
	Release    [32]byte `cbor:"1,keyasint"`
	Activation [32]byte `cbor:"2,keyasint"`
	Started    uint64   `cbor:"3,keyasint"`
	Observed   uint64   `cbor:"4,keyasint"`
	Hours      uint64   `cbor:"5,keyasint"`
	Until      int64    `cbor:"6,keyasint"`
}

func (t paidTerm) remaining() int64 {
	if t.Started == 0 || t.Observed < t.Started || t.Hours == 0 || t.Hours > rpc.LocalPaymentMaxHours {
		return 0
	}
	elapsed := t.Observed - t.Started
	if elapsed >= t.Hours*3600 {
		return 0
	}
	return int64(t.Hours*3600 - elapsed)
}

func (t paidTerm) matches(release, activation [32]byte, expires int64) bool {
	return t.Release == release && t.Activation == activation && t.Until > 0 && t.Until <= expires && t.remaining() > 0
}

func readPaidTerm(dir string, release, activation [32]byte, expires int64) (paidTerm, error) {
	raw, err := readFleetFile(dir, paidTermFile, 512)
	if err != nil {
		return paidTerm{}, err
	}
	t, err := records.DecodeUnsigned[paidTerm](raw)
	if err != nil || !t.matches(release, activation, expires) {
		return paidTerm{}, errWasmProfile
	}
	return t, nil
}

// Re-reading a stalled chain or replaying an activation must never grant a
// new full term. Only the extra hours of an extension can move the ceiling
// forward. An accelerated chain can bring it closer.
func (next paidTerm) limit(old paidTerm, now int64) (paidTerm, error) {
	next.Until = min(next.Until, now+next.remaining())
	if old != (paidTerm{}) {
		if old.Started != next.Started || old.Hours > next.Hours || old.Observed > next.Observed {
			return paidTerm{}, errWasmProfile
		}
		next.Until = min(next.Until, old.Until+int64(next.Hours-old.Hours)*3600)
		if old.Hours == next.Hours && old.Until == next.Until {
			next = old
		}
	}
	if next.Until <= now {
		return paidTerm{}, errWasmProfile
	}
	return next, nil
}

// Called under the agent's or place's change slot. Write before publishing
// activation, so a crash cannot leave an activated paid replica without a cap.
func savePaidTerm(ctx context.Context, dir string, next paidTerm, release, activation [32]byte, expires int64, run *agentRun) error {
	if !next.matches(release, activation, expires) {
		return errWasmProfile
	}
	var old paidTerm
	if _, err := os.Lstat(filepath.Join(dir, paidTermFile)); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(filepath.Join(dir, "activation.hex")); !errors.Is(err, os.ErrNotExist) {
			return errWasmProfile
		}
	} else {
		old, err = readPaidTerm(dir, release, activation, expires)
		if err != nil {
			return errWasmProfile
		}
	}
	t, err := next.limit(old, time.Now().Unix())
	if err != nil || t == old {
		return err
	}
	raw, err := records.Canonical(t)
	if err != nil || replaceFleetFile(ctx, dir, paidTermFile, raw) != nil {
		return errWasmProfile
	}
	run.wakePaid()
	return nil
}

func (run *agentRun) wakePaid() {
	if run != nil {
		select {
		case run.paidWake <- struct{}{}:
		default:
		}
	}
}

// Start the local budget before the verified chain read. Neither the RPC
// latency nor a replay on a disconnected provider adds to purchased runtime.
func (h *agentHost) recordPaid(ctx context.Context, a *hostedAgent, result settlement.Result, before time.Time, waitForHosts bool) error {
	s := result.Summary
	if s.Status != 2 {
		return nil
	}
	if a.place == nil || !a.place.Paid || s.Release != "0x"+fleetHex(a.release) {
		return errWasmProfile
	}
	h.mu.Lock()
	run := a.run
	h.mu.Unlock()
	var spec *fleetSpec
	if run != nil {
		spec = run.fleet.fleetSpec
	} else {
		f, err := readFleet(a.dir)
		if err != nil || f.pin != a.release {
			return errWasmProfile
		}
		spec = &f
	}
	t := paidTerm{Release: a.release, Activation: spec.activation, Started: s.StartedAt, Observed: s.ObservedAt, Hours: s.Hours}
	t.Until = min(a.record.Expires, before.Unix()+t.remaining())
	notify := run
	if waitForHosts {
		notify = nil
	}
	if err := savePaidTerm(ctx, a.dir, t, a.release, spec.activation, a.record.Expires, notify); err != nil {
		if waitForHosts {
			run.wakePaid()
		}
		return err
	}
	if waitForHosts && !h.confirmExtension(ctx, spec) {
		run.wakePaid()
		return errWasmProfile
	}
	return nil
}

// Keep the owner change slot until all primaries and the spare node have
// persisted the new ceiling. A lost acknowledgement is safe to retry. The
// ordinary delivery loop also retries while an unreachable host is offline.
func (h *agentHost) confirmExtension(ctx context.Context, f *fleetSpec) bool {
	t, err := readPaidTerm(f.dir, f.pin, f.activation, f.r.Expires)
	approval := f.approval()
	if err != nil || approval == nil || t.Until <= time.Now().Unix() || f.place == nil || len(f.place.Nodes) == 0 {
		return false
	}
	m := signedMessage{Agent: f.r.Agent, Release: f.pin, Signed: approval, Term: &t}
	results := make(chan uint8, len(f.place.Nodes))
	for _, node := range f.place.Nodes {
		go func() {
			status, _ := h.net.tell(ctx, node, placeActivate, m)
			results <- status
		}()
	}
	ok := true
	for range f.place.Nodes {
		if <-results != placeOK {
			ok = false
		}
	}
	return ok
}

// A funded primary may run its initial test before activation. A missing
// ceiling after activation, or a corrupt one, always prevents a restart.
func placeDeadline(f *fleetSpec) (int64, error) {
	if _, err := os.Lstat(filepath.Join(f.dir, paidTermFile)); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(filepath.Join(f.dir, "activation.hex")); errors.Is(err, os.ErrNotExist) {
			return f.r.Expires, nil
		}
	}
	t, err := readPaidTerm(f.dir, f.pin, f.activation, f.r.Expires)
	return t.Until, err
}

// Track both the wall clock and continuous elapsed time including suspend.
// An authenticated extension wakes the timer only after durable installation.
func watchPlaceDeadline(ctx context.Context, run *agentRun) {
	defer run.stop()
	start, ok := monitor.ContinuousTime()
	origin := time.Now()
	if !ok {
		return
	}
	f := run.fleet.fleetSpec
	until, err := placeDeadline(f)
	for err == nil {
		elapsed, ok := monitor.ContinuousTime()
		now := time.Now()
		if !ok || elapsed < start || now.Before(time.Unix(run.fleet.r.Issued, 0)) {
			return
		}
		end := time.Unix(until, 0)
		left := min(end.Sub(now), end.Sub(origin)-(elapsed-start))
		if left <= 0 {
			// A timer and the extension wakeup can become ready together.
			// Recheck the durable decision before shutting down a renewed run.
			if latest, err := readPaidTerm(f.dir, f.pin, f.activation, f.r.Expires); err == nil && latest.Until > until {
				until = latest.Until
				continue
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-run.paidWake:
			var term paidTerm
			term, err = readPaidTerm(f.dir, f.pin, f.activation, f.r.Expires)
			until = term.Until
		case <-time.After(min(left, time.Second)):
		}
	}
}
