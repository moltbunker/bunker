package dispatch

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/storage"
)

// The writer and delivery log must share one transactional owner store.
// A trusted caller can otherwise accidentally stage a non-idempotent grant
// once per courier, each with a fresh attempt budget.
func TestStageOwnerRejectsForeignStore(t *testing.T) {
	f := newScenario(t, false)
	for range 2 {
		foreign := dispatcher(testStore(t, ""), f.svc, f.svc.clock, f.rule)
		if err := foreign.StageOwner(t.Context(), f.writer, f.id, f.raw); !errors.Is(err, ErrDenied) {
			t.Fatalf("foreign owner staging returned %v", err)
		}
		if _, err := foreign.State.Delivery(t.Context(), f.id); !errors.Is(err, storage.ErrDelivery) {
			t.Fatalf("foreign store acquired a delivery row: %v", err)
		}
	}
	if _, err := f.owner.Send(t.Context(), f.id); err != nil || f.svc.applied != 1 {
		t.Fatalf("owner delivery failed: %v", err)
	}
}

type deliverFunc func(context.Context, []byte) ([]byte, error)

func (fn deliverFunc) Deliver(ctx context.Context, data []byte) ([]byte, error) {
	return fn(ctx, data)
}

func TestRecheckAfterDurableAttempt(t *testing.T) {
	for _, name := range []string{"clock rollback", "policy change", "cancellation", "expiry"} {
		t.Run(name, func(t *testing.T) {
			f := newScenario(t, false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			f.svc.clock.Advance(10 * time.Second)
			calls := 0
			f.owner.Current = func(context.Context, policy.Digest) (Rule, error) {
				calls++
				rule := f.rule
				if calls == 2 {
					switch name {
					case "clock rollback":
						// Still inside the grant and later than the initial staging.
						f.svc.clock.Advance(-time.Second)
					case "policy change":
						rule.Anchor.Generation++
					case "cancellation":
						cancel()
					case "expiry":
						f.svc.clock.Advance(50 * time.Second)
					}
				}
				return rule, nil
			}
			f.owner.Recipient = deliverFunc(func(context.Context, []byte) ([]byte, error) {
				t.Fatal("invoked transport after failed revalidation")
				return nil, nil
			})
			want := ErrDenied
			if name == "cancellation" {
				want = context.Canceled
			} else if name == "expiry" {
				want = ErrReconcile
			}
			if _, err := f.owner.Send(ctx, f.id); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
			row, err := f.owner.State.Delivery(t.Context(), f.id)
			if err != nil || row.Attempts != 1 || row.ObservedMS < f.rule.StartsMS+10000 {
				t.Fatalf("durable attempt lost: %v", err)
			}
			if name == "expiry" && row.Phase != "reconcile" {
				t.Fatalf("post-attempt expiry left phase %q", row.Phase)
			}
		})
	}
}

func TestExpirySurvivesRestartAndClockRollback(t *testing.T) {
	f := newScenario(t, true)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	courier := dispatcher(testStore(t, dir), f.svc, f.svc.clock, f.rule)
	if err := courier.StageForward(t.Context(), f.id, f.raw); err != nil {
		t.Fatal(err)
	}
	f.svc.clock.Advance(time.Minute)
	if _, err := courier.Send(t.Context(), f.id); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired voucher returned %v", err)
	}
	if err := courier.State.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.svc.clock.Advance(-time.Second)
	courier.State = testStore(t, dir)
	if _, err := courier.Send(t.Context(), f.id); !errors.Is(err, ErrDenied) {
		t.Fatalf("restored expired voucher returned %v", err)
	}
	if f.svc.requests != 0 {
		t.Fatal("rewinding into the grant window revived an expired delivery")
	}
}

func TestAmbiguousExpiryAllowsOnlySignedConfirmation(t *testing.T) {
	f := newScenario(t, false)
	f.owner.Recipient = deliverFunc(func(ctx context.Context, data []byte) ([]byte, error) {
		if _, err := f.svc.Deliver(ctx, data); err != nil {
			t.Fatal(err)
		}
		f.svc.clock.Advance(time.Minute)
		return nil, ErrUncertain
	})
	if _, err := f.owner.Send(t.Context(), f.id); !errors.Is(err, ErrReconcile) {
		t.Fatalf("unresolved expired action returned %v", err)
	}
	if _, err := f.owner.Confirm(t.Context(), f.id, f.raw); !errors.Is(err, ErrDenied) {
		t.Fatal("accepted the wrong evidence")
	}
	if _, err := f.owner.Confirm(t.Context(), f.id, f.svc.proof); err != nil {
		t.Fatalf("rejected authentic historical evidence: %v", err)
	}
	if _, err := f.owner.Send(t.Context(), f.id); err != nil || f.svc.requests != 1 {
		t.Fatalf("retried a confirmed action: %v", err)
	}
}

func TestStagingClockRequiresAuthenticatedVoucher(t *testing.T) {
	f := newScenario(t, true)
	ctx := t.Context()
	f.svc.clock.Advance(10 * time.Second)
	if err := f.owner.StageForward(ctx, f.id, f.raw); err != nil {
		t.Fatal(err)
	}
	staged := f.svc.clock.Now().UnixMilli()
	f.svc.clock.Advance(time.Minute)
	if err := f.owner.StageForward(ctx, f.id, f.raw[:1]); !errors.Is(err, ErrDenied) {
		t.Fatal("invalid expired voucher modified delivery state")
	}
	row, err := f.owner.State.Delivery(ctx, f.id)
	if err != nil || row.ObservedMS != staged {
		t.Fatalf("unexpected staging clock: %v", err)
	}
	if err := f.owner.StageForward(ctx, f.id, f.raw); !errors.Is(err, ErrDenied) {
		t.Fatal("expired voucher accepted")
	}
	f.svc.clock.Advance(-20 * time.Second)
	if _, err := f.owner.Send(ctx, f.id); !errors.Is(err, ErrDenied) || f.svc.requests != 0 {
		t.Fatal("expired staging observation lost")
	}
}

func TestTransportBoundedByVoucherDeadline(t *testing.T) {
	f := newScenario(t, false)
	const remaining = 200 * time.Millisecond
	f.svc.clock.Advance(time.Minute - remaining)
	f.owner.Recipient = deliverFunc(func(ctx context.Context, data []byte) ([]byte, error) {
		until, ok := ctx.Deadline()
		if !ok || time.Until(until) > remaining {
			t.Fatal("transport exceeded the remaining voucher lifetime")
		}
		proof, err := f.svc.Deliver(ctx, data)
		if err != nil {
			t.Fatal(err)
		}
		<-ctx.Done()
		return proof, nil
	})
	if _, err := f.owner.Send(t.Context(), f.id); !errors.Is(err, ErrReconcile) || f.svc.requests != 1 {
		t.Fatalf("late result committed or retried: %v", err)
	}
}
