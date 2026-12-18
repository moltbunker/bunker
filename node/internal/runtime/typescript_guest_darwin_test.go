//go:build integration && darwin && cgo && typescript_guest

package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	wire "bunker.local/node/internal/rpc/workerv1"
)

// Uses the real, isolated validator and worker. The test binary alone can
// choose the TypeScript fixture. No provider or release allowlist changes.
func TestSandboxedTypeScriptGuest(t *testing.T) {
	read := func(name string) []byte {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	data := read(localFile(t, "target/paper-typescript.component.wasm"))
	pin := sha256.Sum256(data)
	if hex.EncodeToString(pin[:]) != strings.TrimSpace(string(read(localFile(t, "sdk/typescript/guest/component.sha256")))) {
		t.Fatal("unreviewed guest")
	}
	binary := hardenFixture(t, "target/debug/bunker-validator")
	w, s := testWorker(t), testCapacity(t)
	v := NewPaperValidator(binary, sha256.Sum256(read(binary)), scratch(t), s)
	if err := v.Check(t.Context(), data, pin); err != nil {
		t.Fatal(err)
	}
	verifyReaped(t, &supervisor{image: v.image}, s)
	for _, tc := range []struct {
		route        string
		input, reply string
		failure      wire.Failure
	}{
		{"search", "search", "p002\np003", 0},
		{"document", "p002", "Encrypted search", 0},
		{"document", "absent", "", wire.Failure_FAILURE_UNSUPPORTED},
		{"search", "\xff", "", wire.Failure_FAILURE_MALFORMED},
	} {
		req := request(data, tc.route, "guest")
		req.Event.Payload = []byte(tc.input)
		start := time.Now()
		out, err := w.supervise(t.Context(), s, testGrant(req), req)
		if err != nil || out.GetFailure() != tc.failure {
			t.Fatal(tc.route, out.GetFailure(), err)
		}
		if tc.failure == 0 && string(out.GetDecision().GetReply()) != tc.reply {
			t.Fatal("unexpected reply")
		}
		t.Logf("isolated worker %s %d ms", tc.route, time.Since(start).Milliseconds())
		verifyReaped(t, w, s)
	}
}
