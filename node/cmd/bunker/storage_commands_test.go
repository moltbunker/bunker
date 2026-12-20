//go:build darwin || linux

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Public owner pin of the published 0x7f BIP39 test vector.
const storageTestOwner = "edb481daecbf889259fc80b23079ecb5d1f0db78dccf2ca573c21cbf49c18bde"

func TestStorageErrorsProtectPrivateDescriptions(t *testing.T) {
	for code, word := range map[codes.Code]string{
		codes.Aborted: "revision", codes.NotFound: "not found", codes.PermissionDenied: "owner",
		codes.ResourceExhausted: "limit", codes.FailedPrecondition: "permissions", codes.Unavailable: "quorum",
		codes.Unimplemented: "configuration", codes.DeadlineExceeded: "retrying",
	} {
		err := storageRPCError(status.Error(code, "private-path"))
		if err == nil || !strings.Contains(err.Error(), word) || strings.Contains(err.Error(), "private-path") {
			t.Fatal("storage error translation", code)
		}
	}
}

func TestStorageRequestFields(t *testing.T) {
	agent := strings.Repeat("11", 32)
	peer := strings.Repeat("22", 32)
	o := storageOptions{owner: storageTestOwner}
	q, err := o.request("discover", nil)
	if err != nil || q.Action != "discover" || len(q.Owner) != 32 || q.Agent != nil || q.Seed != nil || q.Data != nil || q.Local != nil {
		t.Fatal("discover carries private data")
	}
	o.file = "/private/input"
	o.revision = 7
	o.artifact = true
	q, err = o.request("put", []string{agent, "bundle.wasm"})
	if err != nil || !q.IsFile || q.File != o.file || q.Revision != 7 || q.Name != "bundle.wasm" || len(q.Agent) != 32 {
		t.Fatal("file request", err)
	}
	o = storageOptions{owner: storageTestOwner, days: 2, revision: 7}
	q, err = o.request("renew", []string{agent})
	if err != nil || q.Seconds != 172800 || q.Revision != 7 {
		t.Fatal("lifetime units", err)
	}
	o = storageOptions{owner: storageTestOwner, duration: 5 * time.Minute, peer: peer, binding: "search"}
	q, err = o.request("secret-grant", []string{agent, "token"})
	if err != nil || q.Seconds != 300 || q.Binding != "search" || q.Node != peer || !strings.Contains(storageWarning(q), peer) {
		t.Fatal("grant scope", err)
	}
}

func TestStorageRunsBindProgramAndScope(t *testing.T) {
	agent := strings.Repeat("11", 32)
	peer := strings.Repeat("22", 32)
	digest := strings.Repeat("ab", 32)
	args := []string{agent, "counter"}
	for _, action := range []string{"run", "secret-run"} {
		o := storageOptions{owner: storageTestOwner, file: "/private/program.wasm", digest: digest}
		if _, err := o.request(action, args); err == nil {
			t.Fatal("missing revision or connector accepted")
		}
		var details []string
		if action == "run" {
			o.revision = 7
			details = []string{"replace only", "revision 7", "empty"}
		} else {
			for _, name := range []string{"Search", "my.tool", strings.Repeat("a", 64)} {
				o.peer, o.binding = peer, name
				if _, err := o.request(action, args); err == nil {
					t.Fatal("accepted invalid WASM binding")
				}
			}
			o.peer, o.binding = peer, "search"
			details = []string{"one call", "search", peer, "existing grant"}
		}
		q, err := o.request(action, args)
		if err != nil || q.Action != action || !bytes.Equal(q.Component, parseStorageID(digest)) || q.File != o.file ||
			q.Name != "counter" || q.IsFile || q.Node != o.peer || q.Binding != o.binding || q.Revision != o.revision {
			t.Fatal("unexpected WASM operation", action, err)
		}
		for _, word := range append(details, digest, "one local run", "counter", "no secret", "never printed") {
			if !strings.Contains(storageWarning(q), word) {
				t.Fatal("missing warning", action, word)
			}
		}
		o.file = "../program.wasm"
		if _, err := o.request(action, args); err == nil {
			t.Fatal("relative program path accepted")
		}
		o.file = "/private/program.wasm"
		for _, bad := range []string{"", "wrong", digest[:62], strings.ToUpper(digest), strings.Repeat("00", 32)} {
			o.digest = bad
			if _, err := o.request(action, args); err == nil {
				t.Fatal("malformed program digest accepted")
			}
		}
	}
}

func TestStorageRejectsInvalidOrUnattendedCalls(t *testing.T) {
	agent := strings.Repeat("11", 32)
	peer := strings.Repeat("22", 32)
	for _, line := range []string{
		"data put " + agent + " note --file relative --revision 2",
		"data run " + agent + " note --program /private/program.wasm --sha256 " + peer + " --revision 1",
		"secret run " + agent + " token --program /private/program.wasm --sha256 " + agent + " --peer " + peer + " --binding search",
		"data get " + agent + " note --out /a/../b",
		"data put " + agent + " ../note --file /private/input --revision 2",
		"data renew " + agent + " --days 367 --revision 2",
		"data renew " + agent + " --days 1",
		"data delete " + agent + " note --revision 0",
		"data recover " + agent + " --revision 2",
		"data handoff " + agent + " --revision 2 --peer bad",
		"data erase " + agent + " --revision 2",
		"data list " + agent,
		"secret grant " + agent + " token --peer " + peer + " --binding search --for 500ms",
		"secret grant " + agent + " token --peer " + peer + " --binding search --for 721h",
		"secret set " + agent + " token --value synthetic-value",
		"secret set " + agent + " token --file /private/token",
		"secret use " + agent + " token --peer " + peer + " --binding search",
		"secret list " + agent,
	} {
		args := append(strings.Fields(line), "--owner", storageTestOwner, "--yes", "--json")
		out, logs, err := runProduct(t, args...)
		if err == nil || out != "" || strings.Contains(logs+err.Error(), "synthetic-value") {
			t.Fatal("invalid or unattended call accepted or echoed", args[1])
		}
	}
}

func TestStorageOutputOnlyReturnsMetadata(t *testing.T) {
	p := &product{json: true}
	cmd := new(cobra.Command)
	var out bytes.Buffer
	cmd.SetOut(&out)
	peer := strings.Repeat("ab", 32)
	for action, raw := range map[string]string{
		"discover":    `{"device":"` + peer + `","agents":["` + peer + `"]}`,
		"secret-list": `{"secrets":[{"name":"search","node":"` + peer + `","binding":"index","active":true,"until":1}]}`,
		"secret-use":  `{}`,
		"get":         `{"revision":2,"bytes":42}`,
		"list":        `{"revision":18446744073709551614,"items":[{"name":"memo","bytes":42,"artifact":true}]}`,
	} {
		out.Reset()
		if err := p.outputStorage(cmd, action, []byte(raw)); err != nil || !json.Valid(out.Bytes()) || (action == "list" && !strings.Contains(out.String(), "18446744073709551614")) {
			t.Fatal("public metadata", action, err)
		}
	}
	for _, raw := range []string{`null`, `{}{}`, `{"token":"private"}`, `{"secrets":[{"name":"token","value":"private"}]}`, `{"secrets":[{"name":"token\u001b[0m"}]}`, `{"warning":"private"}`, `{"secrets":[{"name":"token","node":"not-a-pin"}]}`} {
		out.Reset()
		if err := p.outputStorage(cmd, "secret-list", []byte(raw)); err != errStorageReply || out.Len() != 0 {
			t.Fatal("unexpected response echoed")
		}
	}
}
