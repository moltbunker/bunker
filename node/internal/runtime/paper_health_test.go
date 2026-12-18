package runtime

import (
	"crypto/sha256"
	"testing"
	"time"

	"bunker.local/node/internal/testkit"
)

func TestPaperHealth(t *testing.T) {
	clock := testkit.NewClock(time.Unix(1_800_000_000, 0))
	if enabled, _, _ := PaperHealth(nil, nil); enabled {
		t.Fatal("missing supervisor reported as enabled")
	}
	for _, remote := range []bool{false, true} {
		var local *paperService
		var replica *PaperReplica
		var q *quarantine
		if remote {
			replica = &PaperReplica{runner: &paperRunner{}}
			q = &replica.runner.worker.history
		} else {
			local = &paperService{}
			q = &local.worker.history
		}
		q.clock = clock
		mark := func(label string, n int) {
			key := workloadKey{sha256.Sum256([]byte(label)), sha256.Sum256([]byte("public"))}
			for range n {
				if err := q.begin(key); err != nil {
					t.Fatal(err)
				}
				q.finish(key, violation)
			}
		}
		mark("one", 1)
		mark("two", quarantineThreshold)
		for range 2 {
			if ok, s, b := PaperHealth(local, replica); !ok || s != 1 || b != 1 {
				t.Fatal("incorrect health", ok, s, b)
			}
		}
		clock.Advance(quarantineWindow)
		if ok, s, b := PaperHealth(local, replica); !ok || s != 0 || b != 0 {
			t.Fatal("expired entries remain")
		}
	}
}
