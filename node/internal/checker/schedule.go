//go:build darwin || linux

package checker

import (
	"context"
	"encoding/hex"
	"time"

	"bunker.local/node/internal/chain/base"
)

const roundBudget = 30 * time.Second

func (s Schedule) valid() bool {
	if s.Observations == 1 {
		return s.Interval == 0
	}
	if s.Observations < 2 || s.Observations > 12 || s.Interval < time.Second {
		return false
	}
	// Divide before multiplying the caller's duration to avoid overflow.
	return s.Interval <= (time.Hour-time.Duration(s.Observations)*roundBudget)/time.Duration(s.Observations-1)
}

func (s Schedule) budget() time.Duration {
	return time.Duration(s.Observations)*roundBudget + time.Duration(s.Observations-1)*s.Interval
}

// Probe the same three signed assignments in a different order per checker.
// A single missed, stale or inconsistent observation disqualifies that slot
// for the entire decision. Other slots remain independent.
func (s Schedule) collect(ctx context.Context, index int, report *Report, probe func(context.Context, int) ([32]byte, bool)) error {
	if !s.valid() || index < 0 || index >= 3 {
		return errProbe
	}
	if s.Observations > 1 {
		report.Samples = make([][3]string, s.Observations)
	}
	var failed [3]bool
	seen := make(map[[32]byte]int, 3*s.Observations)
	for round := 0; round < s.Observations; round++ {
		if round != 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(s.Interval):
			}
		}
		for offset := range report.Exchanges {
			if err := ctx.Err(); err != nil {
				return err
			}
			slot := (index + offset) % 3
			call, stop := context.WithTimeout(ctx, 9*time.Second)
			exchange, ok := probe(call, slot)
			ok = ok && call.Err() == nil
			stop()
			if !ok || exchange == [32]byte{} {
				failed[slot] = true
				continue
			}
			if previous, duplicate := seen[exchange]; duplicate {
				failed[slot], failed[previous] = true, true
				continue
			}
			seen[exchange] = slot
			report.Exchanges[slot] = hex.EncodeToString(exchange[:])
			if len(report.Samples) > 0 {
				report.Samples[round][slot] = report.Exchanges[slot]
			}
		}
	}
	for i, missed := range failed {
		if missed {
			report.Exchanges[i] = ""
		}
	}
	return ctx.Err()
}

// One entry per reservation for the lifetime of this ephemeral voting key.
// A new hour supersedes the last one, so no previous hour can be signed
// again. Never evict and silently forget a decision.
const maxReservations = 4096

type decision struct {
	owner, release  string
	providers       [3]string
	hour            uint32
	observed, votes [3]string
}

type history map[string]decision

func (h history) begin(req Request) (decision, error) {
	if req.Hour == nil || len(req.Providers) != 3 {
		return decision{}, errProbe
	}
	current := decision{owner: req.Owner, release: req.Release, providers: [3]string(req.Providers), hour: *req.Hour}
	previous, exists := h[req.Agent]
	if !exists {
		if len(h) >= maxReservations {
			return decision{}, errProbe
		}
		return current, nil
	}
	if previous.owner != current.owner || previous.release != current.release || previous.providers != current.providers || previous.hour > current.hour {
		return decision{}, errProbe
	}
	if previous.hour == current.hour {
		return previous, nil
	}
	return current, nil
}

// Check the whole decision before signing any slot. A partial retry can add
// a missing observation, but it never clears a vote already made.
func (d *decision) review(req Request, report *Report, decide func(int, string) string) ([3][]byte, error) {
	var digests [3][]byte
	for slot, observed := range report.Observed {
		if observed == "" {
			continue
		}
		evidence := observed
		if decide != nil {
			evidence = decide(slot, observed)
		}
		if d.votes[slot] != "" && (d.observed[slot] != observed || d.votes[slot] != evidence) {
			return [3][]byte{}, errProbe
		}
		digest, err := base.AttestationDigest(req.Escrow, "0x"+req.Agent, slot, d.hour, d.providers[slot], evidence)
		if err != nil {
			return [3][]byte{}, errProbe
		}
		d.observed[slot], d.votes[slot] = observed, evidence
		report.Votes[slot] = evidence
		digests[slot] = digest
	}
	return digests, nil
}
