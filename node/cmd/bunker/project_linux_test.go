package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/wasmapp"
)

func TestLinuxProjectReview(t *testing.T) {
	dir, build := t.TempDir(), t.TempDir()
	put := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	hash := func(text string) string { return buildHex(sha256.Sum256([]byte(text))) }
	const program = "\x00asm\x0d\x00\x01\x00synthetic program"
	const source = "public example"
	const valid = `{"name":"demo","language":"c","source":"agent.c","test":{"route":"upper","input":"a","reply":"A"}}`
	manifest := filepath.Join(dir, projectFile)
	src := filepath.Join(dir, "agent.c")
	put(src, source)
	put(filepath.Join(build, "agent.wasm"), program)
	receipt := wasmapp.Receipt{Profile: "local-c-v1", Source: hash(source), Image: hash("image"), Kit: hash("kit"),
		Component: hash(program), Core: hash("core"), Builds: 2, Route: "upper", Input: hash("a"), Expected: hash("A")}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	put(filepath.Join(build, "receipt.json"), string(raw))
	pin := hash(string(raw))
	check := func(ok bool, input string, supplied bool, component, receipt string) {
		t.Helper()
		var b linuxBuild
		err := b.inspectProject(t.Context(), dir, build, input, supplied, component, receipt)
		if (err == nil) != ok || ok && (b.name != "demo" || string(b.input) != "a" || b.build != build) {
			t.Fatalf("unexpected project check, wanted success %t, got %v", ok, err)
		}
	}
	put(manifest, valid)
	check(true, "", false, hash(program), pin)
	check(true, "a", true, hash(program), pin)
	check(false, "", true, hash(program), pin)
	check(false, "", false, "", pin)
	check(false, "", false, hash(program), "")
	check(false, "", false, hash(program), hash("wrong"))
	for _, invalid := range []string{
		strings.Replace(valid, `"c"`, `"rust"`, 1),
		strings.Replace(valid, `"upper"`, `"other"`, 1),
		strings.Replace(valid, `"reply":"A"`, `"reply":"B"`, 1),
		strings.Replace(valid, `"input":"a"`, `"input":"b","input":"a"`, 1),
		strings.Replace(valid, `"agent.c"`, `"../agent.c"`, 1),
		strings.Replace(valid, `"name"`, `"Name"`, 1),
		strings.Replace(valid, `"name"`, `"other":null,"name"`, 1),
		valid + "{}", strings.Repeat(" ", 64<<10) + valid,
	} {
		put(manifest, invalid)
		check(false, "", false, hash(program), pin)
	}
	put(manifest, valid)
	put(src, source+" changed")
	check(false, "", false, hash(program), pin)
	put(src, source)
	if os.Rename(src, src+".old") != nil || os.Symlink(src+".old", src) != nil {
		t.Fatal("cannot make fixture link")
	}
	check(false, "", false, hash(program), pin)
}

// The public SDK author's output for digit 3 matches the reviewed Docker
// component. The test only compares these bytes against its pinned receipt.
const shiftSourceLinux = `#include "bunker.h"

int handle(const byte *route, size32 r, const byte *input, size32 n,
           byte reply[BUNKER_REPLY_MAX]) {
    if (r != 5 || route[0]!='s' || route[1]!='h' || route[2]!='i' ||
        route[3]!='f' || route[4]!='t') return BUNKER_UNSUPPORTED;
    if (n > BUNKER_REPLY_MAX) return BUNKER_MALFORMED;
    const int shift = 3;
    for (size32 i = 0; i < n; ++i) {
        byte c = input[i];
        reply[i] = c >= 'a' && c <= 'z' ? 'a' + (c - 'a' + shift) % 26 : c;
    }
    return (int)n;
}
`

func TestLinuxProjectCLI(t *testing.T) {
	cli := os.Getenv("BUNKER_TEST_CLI")
	if cli == "" || os.Getenv("BUNKER_TEST_LINUX_DEPLOY") != "restricted" {
		t.Skip("requires the disposable Linux installer fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	dir := t.TempDir()
	node := filepath.Join(dir, "node")
	run := func(ok bool, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, cli, append([]string{"--node", node}, args...)...)
		out, err := cmd.Output()
		if (err == nil) != ok {
			t.Fatalf("unexpected %s result, wanted success %t, got %v", args[0], ok, err)
		}
		return out
	}
	run(true, "daemon", "start")
	defer run(true, "daemon", "stop")
	for _, lang := range starterLanguages {
		name := "demo-" + lang.id
		out := run(true, "new", name, "--lang", lang.id, "--dir", dir)
		if !strings.Contains(string(out), "--build BUILD_DIR --sha256") {
			t.Fatal("missing Linux build instructions")
		}
		raw, err := os.ReadFile(filepath.Join(dir, name, projectFile))
		var pr project
		if err != nil || json.Unmarshal(raw, &pr) != nil || pr.Name != name || pr.Source != lang.file || pr.Language != lang.id {
			t.Fatal("incorrect project", lang.id)
		}
	}
	const component = "ace89deef7f6f11a9a18e25197596b5da3856f64f35cdf7ba007aa0897307aff"
	const receipt = "667604b0d9eec4086d68de28115a08f9e90513cf250586075bf5774d8d7ac86c"
	folder := filepath.Join(dir, "demo-c")
	args := []string{"deploy", folder, "--build", "/lab/build", "--sha256", component, "--receipt-sha256", receipt, "--json"}
	run(false, append(args, "--plan")...)
	manifest := `{"name":"shift","language":"c","source":"agent.c","test":{"route":"shift","input":"xyz","reply":"abc"}}`
	if os.WriteFile(filepath.Join(folder, projectFile), []byte(manifest), 0600) != nil ||
		os.WriteFile(filepath.Join(folder, "agent.c"), []byte(shiftSourceLinux), 0600) != nil {
		t.Fatal("could not update the disposable starter")
	}
	var plan struct {
		Name, Route, Recipe string
		Source              string `json:"source_sha256"`
	}
	if json.Unmarshal(run(true, append(args, "--plan")...), &plan) != nil || plan.Name != "shift" ||
		plan.Route != "shift" || plan.Recipe != "local-c-v1" || plan.Source != buildHex(sha256.Sum256([]byte(shiftSourceLinux))) {
		t.Fatal("preview did not bind the reviewed project")
	}
	owner, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var draft agentView
	if json.Unmarshal(run(true, append(args, "--prepare-only", "--owner", hex.EncodeToString(owner))...), &draft) != nil ||
		draft.Name != "shift" || draft.State != "prepared" {
		t.Fatal("could not prepare the reviewed project")
	}
	run(true, "retire", draft.ID, "--yes")
}
