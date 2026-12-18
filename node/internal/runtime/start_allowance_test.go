package runtime

import (
	"testing"
	"time"
)

// A program up to 2 MiB starts within the usual limits. A larger one gets
// its compile allowance and 2 s per MiB for the transfer on top.
func TestStartAllowance(t *testing.T) {
	for _, c := range []struct {
		program int
		want    time.Duration
	}{
		{0, 0},
		{2 << 20, 0},
		{2<<20 + 1, 38 * time.Second},    // 34 s to compile, 4 s to arrive
		{48 << 20, 222 * time.Second},    // 126 s and 96 s
		{maxPortable, 286 * time.Second}, // 158 s and 128 s
	} {
		if got := StartAllowance(c.program); got != c.want {
			t.Errorf("StartAllowance(%d) = %v, want %v", c.program, got, c.want)
		}
	}
	if maxPortable != 64<<20 {
		t.Fatal("the largest program is no longer 64 MiB", maxPortable)
	}
}
