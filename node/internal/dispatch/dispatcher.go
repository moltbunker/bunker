package dispatch

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"regexp"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

var leaseID = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")

func (r Rule) valid() bool {
	e, a := r.Request, r.Anchor
	return records.ValidNetwork(a.Network) && records.ValidIssuer(a.Owner[:]) && records.ValidIssuer(a.Audience[:]) &&
		a.Owner != a.Audience && a.Head != (policy.Digest{}) && a.Generation != 0 &&
		e.MaxSpendMicrounits == 0 && e.Seconds > 0 && e.Seconds <= 300 &&
		leaseID.MatchString(e.LeaseID) && records.ValidIssuer(e.Provider[:]) && records.ValidIssuer(e.Recipient[:]) &&
		e.Recipient != a.Owner && r.Operation != (policy.Digest{}) && r.StartsMS > 0 && r.EndsMS > r.StartsMS &&
		r.EndsMS-r.StartsMS <= 86400000
}

func (d Dispatcher) rule(ctx context.Context, id policy.Digest) (Rule, error) {
	if err := ctx.Err(); err != nil {
		return Rule{}, err
	}
	if d.Current == nil || d.State == nil || d.Now == nil || id == (policy.Digest{}) {
		return Rule{}, ErrDenied
	}
	rule, err := d.Current(ctx, id)
	if cause := ctx.Err(); cause != nil {
		return Rule{}, cause
	}
	if err != nil || rule.Operation != id || !rule.valid() {
		return Rule{}, ErrDenied
	}
	return rule, nil
}

// StageOwner compares a separately signed voucher with the already committed
// send. A guest may propose these bytes but cannot authorize their delivery.
func (d Dispatcher) StageOwner(ctx context.Context, w *storage.Writer, id policy.Digest, raw []byte) error {
	r, err := d.rule(ctx, id)
	if err != nil {
		return err
	}
	if !w.UsesStore(d.State) {
		return ErrDenied
	}
	binding, body, err := w.Command(ctx, r.Anchor, id)
	if err != nil || binding != Binding {
		return ErrDenied
	}
	expected, err := records.Canonical(r.Request)
	if err != nil || !bytes.Equal(body, expected) {
		return ErrDenied
	}
	return d.stage(ctx, r, raw)
}

// StageForward accepts only a public, preapproved single-use grant. Multiple
// independent couriers are safe only if the recipient deduplicates durably.
func (d Dispatcher) StageForward(ctx context.Context, id policy.Digest, raw []byte) error {
	r, err := d.rule(ctx, id)
	if err != nil {
		return err
	}
	if !r.Deduplicates {
		return ErrDenied
	}
	return d.stage(ctx, r, raw)
}

func (d Dispatcher) stage(ctx context.Context, r Rule, raw []byte) error {
	if len(raw) > 2048 {
		return ErrDenied
	}
	raw = bytes.Clone(raw)
	now := d.Now().UnixMilli()
	if now >= r.EndsMS {
		return d.expire(ctx, r, raw, now)
	}
	if _, err := r.Authorize(raw, now); err != nil {
		return err
	}
	return d.State.StageDelivery(ctx, r.Operation, raw, now)
}

// Only an exact, signed voucher can change a staged operation's clock.
func (d Dispatcher) expire(ctx context.Context, r Rule, raw []byte, now int64) error {
	if _, err := r.verify(raw); err != nil {
		return err
	}
	if err := d.State.ExpireDelivery(ctx, r.Operation, raw, now); err != nil && !errors.Is(err, storage.ErrDelivery) {
		return err
	}
	return ErrDenied
}

// Verify externally returned evidence again even after a local "accepted"
// marker. Forwarding peers may return any bytes, including an old receipt.
func (d Dispatcher) Confirm(ctx context.Context, id policy.Digest, evidence []byte) (Acceptance, error) {
	if len(evidence) > 1024 {
		return Acceptance{}, ErrDenied
	}
	evidence = bytes.Clone(evidence)
	rule, err := d.rule(ctx, id)
	if err != nil {
		return Acceptance{}, err
	}
	row, err := d.State.Delivery(ctx, id)
	if err != nil {
		return Acceptance{}, err
	}
	now := d.Now().UnixMilli()
	a, err := rule.VerifyReceipt(row.Voucher, evidence, now)
	if err != nil {
		return Acceptance{}, err
	}
	if err := d.State.AcceptDelivery(ctx, id, row.Voucher, evidence, now); err != nil {
		return Acceptance{}, err
	}
	return a, nil
}

// Send never holds a transaction during transport. A restart consumes the
// remaining durable attempt budget, never a new operation ID.
func (d Dispatcher) Send(parent context.Context, id policy.Digest) (Acceptance, error) {
	if d.Recipient == nil {
		return Acceptance{}, ErrDenied
	}
	ctx, cancel := context.WithTimeout(parent, 7*time.Second)
	defer cancel()
	for attempt := 0; attempt <= maxAttempts; attempt++ {
		r, err := d.rule(ctx, id)
		if err != nil {
			return Acceptance{}, err
		}
		row, err := d.State.Delivery(ctx, id)
		if err != nil {
			return Acceptance{}, err
		}
		now := d.Now().UnixMilli()
		if now < row.ObservedMS {
			return Acceptance{}, ErrDenied
		}
		if row.Phase == "accepted" {
			return r.VerifyReceipt(row.Voucher, row.Evidence, now)
		}
		if row.Phase == "reconcile" {
			return Acceptance{}, ErrReconcile
		}
		if now >= r.EndsMS {
			return Acceptance{}, d.expire(ctx, r, row.Voucher, now)
		}
		if _, err := r.Authorize(row.Voucher, now); err != nil {
			return Acceptance{}, err
		}
		attemptMS := now
		if err := d.State.StartAttempt(ctx, row, attemptMS, r.Deduplicates); err != nil {
			return Acceptance{}, err
		}
		// Persist first, then revalidate against a potentially rotated local policy.
		current, err := d.rule(ctx, id)
		if err != nil {
			return Acceptance{}, err
		}
		now = d.Now().UnixMilli()
		if current != r || now < attemptMS {
			return Acceptance{}, ErrDenied
		}
		if now >= r.EndsMS {
			return Acceptance{}, d.expire(ctx, r, row.Voucher, now)
		}
		budget := min(2*time.Second, time.Duration(r.EndsMS-now)*time.Millisecond)
		call, stop := context.WithTimeout(ctx, budget)
		if err := call.Err(); err != nil {
			stop()
			return Acceptance{}, err
		}
		proof, err := d.Recipient.Deliver(call, bytes.Clone(row.Voucher))
		late := call.Err()
		stop()
		if late == nil && err == nil {
			a, err := d.Confirm(ctx, id, proof)
			if err == nil {
				return a, nil
			}
			if !errors.Is(err, ErrDenied) {
				return Acceptance{}, err
			}
		}
		if err := ctx.Err(); err != nil {
			return Acceptance{}, err
		}
		if r.Deduplicates && row.Attempts+1 < maxAttempts {
			var b [1]byte
			rand.Read(b[:])
			select {
			case <-ctx.Done():
				return Acceptance{}, ctx.Err()
			case <-time.After(time.Duration(15+int(b[0])%36) * time.Millisecond):
			}
		}
	}
	return Acceptance{}, ErrUncertain
}
