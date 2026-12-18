//go:build integration && linux

package runtime

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Agents that misbehave, on a real Linux host under the launcher. Each one
// is stopped at its limit or its decision is refused, a program that keeps
// at it is no longer started, nothing is left behind and a neighbour
// answers as before.
func TestNativeLinuxHostileAgents(t *testing.T) {
	ctx, dir, path, pin, capacity := nativeHost(t)
	read := func(name string) ([]byte, [32]byte) {
		t.Helper()
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data, sha256.Sum256(data)
	}
	probe, probed := read("../../../target/runtime-probe.component.wasm")
	// A decision beyond a public request's authority is ended by the worker
	// at the request's own limits, or refused by the supervisor after it.
	denied := func(err error) bool { return isLimit(err) || errors.Is(err, ErrDenied) }
	for _, c := range []struct {
		what, route string
		input       []byte
		stopped     func(error) bool
	}{
		{"never returns", "loop", nil, isLimit},
		{"replies with 4 MiB where 64 KiB is allowed", "grow", nil, isLimit},
		{"orders an effect that nobody granted", "effect", []byte("x"), denied},
		{"changes state and sends, as a public request", "owner-append", []byte("x"), denied},
		{"writes state as a public request", "empty-write", nil, denied},
	} {
		// A runner of its own, so that one case's strikes don't refuse the next.
		reply, err := NewLocalRunner(path, pin, dir).RunWithin(ctx, capacity, 64<<20, 64<<10, probe, probed, c.route, c.input)
		if reply != nil || !c.stopped(err) {
			t.Fatalf("an agent that %s: %q, %v", c.what, reply, err)
		}
		t.Logf("an agent that %s: %v", c.what, err)
	}

	// One request's memory is gone before the next.
	fresh := NewLocalRunner(path, pin, dir)
	for range 2 {
		if reply, err := fresh.RunWithin(ctx, capacity, 64<<20, 64<<10, probe, probed, "memory", nil); err != nil || !bytes.Equal(reply, []byte{0}) {
			t.Fatalf("memory carried over: %q, %v", reply, err)
		}
	}

	// An agent that takes all the memory it can: up to its grant, and
	// ended by the worker itself one page later, never by the kernel.
	if name := os.Getenv("BUNKER_TEST_GROW_AGENT"); name != "" {
		grow, grown := read(name)
		const grant = 512 << 20
		r := NewLocalRunner(path, pin, dir)
		for _, c := range []struct {
			memory uint64
			want   uint32
			ok     bool
		}{{64 << 20, 17, true}, {64 << 20, grant>>16 - 1, false}, {grant, grant>>16 + 1, false}, {grant, grant>>16 - 1, true}} {
			reply, err := r.RunWithin(ctx, capacity, c.memory, 64<<10, grow, grown, "grow", pages(c.want))
			if c.ok && (err != nil || !bytes.Equal(reply, pages(c.want))) || !c.ok && !isLimit(err) {
				t.Fatalf("%d pages with %d MiB: %q, %v", c.want, c.memory>>20, reply, err)
			}
			t.Logf("%d pages with %d MiB granted: %v", c.want, c.memory>>20, err)
		}
	}

	// A program that keeps breaking its limits is refused without a worker.
	// Another program on the same runner is not affected.
	r := NewLocalRunner(path, pin, dir)
	var last error
	tries := 0
	for ; tries <= quarantineThreshold && !errors.Is(last, ErrQuarantine); tries++ {
		_, last = r.RunWithin(ctx, capacity, 64<<20, 64<<10, probe, probed, "loop", nil)
	}
	if !errors.Is(last, ErrQuarantine) {
		t.Fatal("still started after", tries, "violations:", last)
	}
	paper, papered := read("../../../target/paper-index.component.wasm")
	if reply, err := r.RunWithin(ctx, capacity, 64<<20, 64<<10, paper, papered, "search", []byte("search")); err != nil || string(reply) != "p002\np003" {
		t.Fatalf("the neighbour: %q, %v", reply, err)
	}
	t.Logf("refused without a worker after %d violations, and the neighbour answered", tries-1)

	// Nothing stays: no launch folder, no job and no worker group.
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != "compiled" || capacity.Stats().ActiveJobs != 0 {
		t.Fatal("left behind:", entries, err, capacity.Stats().ActiveJobs)
	}
	groups, err := os.ReadDir(filepath.Join(cgroupRoot, controlParent()))
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups {
		if strings.HasPrefix(g.Name(), "worker-") {
			t.Fatal("left a worker group:", g.Name())
		}
	}
}
