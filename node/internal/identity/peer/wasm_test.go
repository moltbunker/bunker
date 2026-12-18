//go:build darwin || linux

package peer

import (
	"os"
	"testing"
	"time"

	"bunker.local/node/internal/records"
)

// A readiness record is a lease. It stands for an hour inside a long run
// and ends with the run in its last hour. A record that names any other
// end is refused, whoever signed it.
func TestWasmLease(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	id, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = id.Close() })
	provider, release, component := [32]byte(id.Public()), [32]byte{1}, [32]byte{2}
	now := time.Now()
	seen, issued := now.Unix(), now.Unix()-10
	week, soon := issued+7*24*3600, seen+1800
	check := func(raw []byte, runEnd int64, at time.Time) (int64, error) {
		return WasmLease(raw, provider, release, component, 9, issued, runEnd, at)
	}
	for _, c := range []struct{ runEnd, want int64 }{{week, seen + WasmLeaseSeconds}, {soon, soon}, {seen + WasmLeaseSeconds, seen + WasmLeaseSeconds}} {
		raw, err := id.SignWasmReady(release, component, 9, seen, c.runEnd)
		if err != nil {
			t.Fatal(err)
		}
		if until, err := check(raw, c.runEnd, now); err != nil || until != c.want {
			t.Fatalf("a run until %d: lease until %d, %v", c.runEnd-seen, until-seen, err)
		}
		if _, err := check(raw, c.runEnd, now.Add(121*time.Second)); err == nil {
			t.Fatal("took a lease two minutes after it was signed")
		}
	}
	// The same provider, signing whatever end it likes.
	forge := func(until int64) []byte {
		payload, err := records.Canonical(wasmReady{Domain: "bunker/wasm-ready", Version: 1, Network: "wasm", Provider: provider,
			Release: release, Component: component, Size: 9, Observed: seen, Expires: until})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := records.Seal(id.state.private, payload)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if until, err := check(forge(seen+WasmLeaseSeconds), week, now); err != nil || until != seen+WasmLeaseSeconds {
		t.Fatal("the forged form of a good lease:", until, err)
	}
	for _, c := range []struct {
		what          string
		until, runEnd int64
	}{
		{"the whole run", week, week},
		{"past the end of the run", week + 1, week},
		{"more than an hour", seen + WasmLeaseSeconds + 1, week},
		{"less than its hour", seen + WasmLeaseSeconds - 1, week},
		{"an hour, in a run that ends sooner", seen + WasmLeaseSeconds, soon},
		{"a second past a run that ends soon", soon + 1, soon},
		{"a second short of a run that ends soon", soon - 1, soon},
	} {
		if _, err := check(forge(c.until), c.runEnd, now); err == nil {
			t.Fatal("took a lease for", c.what)
		}
	}
}
