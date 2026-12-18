//go:build integration && (darwin || linux)

package runtime

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"

	wire "bunker.local/node/internal/rpc/workerv1"
)

// One digest over everything the real worker gives back for the requests
// below. A platform qualifies only when its own worker, under its own
// isolation, reaches this exact value with these exact programs.
const sameResultsDigest = "996b3301d257586f57f1447275a2c8ec23e434dd4fe74b6f4b45cc12c390f6d8"

var sameResultsPrograms = map[string]string{
	"paper-index":   "9f7651f28bb3e00ba5853c558673c6e534d615560690e1c47d557c60fb9523eb",
	"runtime-probe": "63b2b18acf1c9242edf56a3ed5ceebb8017ccbf72f2eb128f441a0a2519a1380",
}

// sameResults sends one fixed list of requests through run, each in a
// fresh worker. The memory request comes twice: a second worker must not
// see what the first one wrote.
func sameResults(t *testing.T, run func(*wire.Invoke) (*wire.Result, error)) {
	t.Helper()
	all := sha256.New()
	put := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		all.Write(n[:])
		all.Write(b)
	}
	for _, c := range []struct{ program, route, input string }{
		{"paper-index", "search", "search"},
		{"paper-index", "search", "absent"},
		{"paper-index", "document", "p002"},
		{"paper-index", "document", "p003"},
		{"paper-index", "document", "p999"},
		{"runtime-probe", "echo", "the same bytes back"},
		{"runtime-probe", "memory", ""},
		{"runtime-probe", "memory", ""},
		{"runtime-probe", "bad", ""},
		{"runtime-probe", "loop", ""},
	} {
		data, err := os.ReadFile("../../../target/" + c.program + ".component.wasm")
		if err != nil {
			t.Fatal(err)
		}
		req := request(data, c.route, "same-results")
		if hex.EncodeToString(req.ComponentSha256) != sameResultsPrograms[c.program] {
			t.Fatalf("%s is not the program this comparison was made with", c.program)
		}
		req.Event.Payload = []byte(c.input)
		if c.route == "loop" {
			req.Limits.WallMs, req.Limits.Fuel = 20, 1000000000
		}
		out, err := run(req)
		if err != nil {
			t.Fatalf("%s %s %q: %v", c.program, c.route, c.input, err)
		}
		d := out.GetDecision()
		if d.GetNextState() != nil || len(d.GetEffects()) != 0 {
			t.Fatalf("%s %s %q changed state or asked for an effect", c.program, c.route, c.input)
		}
		put(req.ComponentSha256)
		put([]byte(c.route))
		put([]byte(c.input))
		put([]byte{byte(out.GetFailure())})
		// A present empty reply and no reply are different answers.
		put([]byte{map[bool]byte{false: 0, true: 1}[d != nil && d.Reply != nil]})
		put(d.GetReply())
		t.Logf("%s %s %q: failure %d, reply %q", c.program, c.route, c.input, out.GetFailure(), d.GetReply())
	}
	if got := hex.EncodeToString(all.Sum(nil)); got != sameResultsDigest {
		t.Fatalf("this platform's results have digest %s, expected %s", got, sameResultsDigest)
	}
}
