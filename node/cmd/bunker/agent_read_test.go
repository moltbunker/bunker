package main

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestRetryAgentRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		err := retryAgentRead(t.Context(), func() error {
			calls++
			if calls == 1 {
				return errNodeBusy
			}
			if calls == 2 {
				return requestError{errAgentBusy, "transient"}
			}
			return nil
		})
		if err != nil || calls != 3 {
			t.Fatal("did not recover from temporary busy", calls, err)
		}
		for _, fail := range []error{errAgentBusy, errAgentFull, errAgentInput, errAgentState, errNodeOffline} {
			calls = 0
			err = retryAgentRead(t.Context(), func() error {
				calls++
				return fail
			})
			want := 1
			if fail == errAgentBusy {
				want = 5
			}
			if calls != want || !errors.Is(err, fail) {
				t.Fatal("unexpected attempts", calls, err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		calls = 0
		err = retryAgentRead(ctx, func() error {
			calls++
			return errAgentBusy
		})
		if calls != 1 || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("lost caller deadline", calls, err)
		}
	})
}
