//go:build integration && linux

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func guestLab(t *testing.T) string {
	t.Helper()
	if os.Getenv("BUNKER_STORAGE_GUEST") != "1" {
		t.Skip("requires disposable delegated Linux storage lab")
	}
	if os.Getenv("BUNKER_TEST_LINUX_LAB") == "" || os.Geteuid() == 0 {
		t.Fatal("expected delegated lab")
	}
	return linuxTestPath(t, "/lab/")
}

func TestStorageGuestKit(t *testing.T) {
	dir := guestLab(t)
	owner, _ := linuxTestOwner(t)
	storageLabWrite(t, dir+"owner", []byte(owner))
}

func TestStorageGuest(t *testing.T) {
	dir := guestLab(t)
	var cfg struct {
		Owner      string
		Connectors []struct{ Agent, Node string }
	}
	raw, err := os.ReadFile(dir + "conf/settings.json")
	if err != nil || json.Unmarshal(raw, &cfg) != nil || len(cfg.Connectors) != 2 {
		t.Fatal("storage configuration")
	}
	agent, peer := cfg.Connectors[0].Agent, cfg.Connectors[0].Node
	call := func(deny bool, group, verb string, args ...string) {
		t.Helper()
		cmd := []string{"--json", "--node", dir + "node", group, verb, agent, "--owner", cfg.Owner, "--vault", dir + "keys/owner.vault"}
		cmd = append(cmd, args...)
		result := linuxTestCLIExit(t, deny, func(expect func(string) string, enter func(string)) {
			expect("Owner passphrase: ")
			enter(linuxTestPhrase)
		}, cmd...)
		defer clear(result)
		if !deny && !json.Valid(result) {
			t.Fatal("invalid command response")
		}
	}
	digest := func(program string) string {
		b, err := os.ReadFile(program)
		if err != nil {
			t.Fatal("missing component")
		}
		return fmt.Sprintf("%x", sha256.Sum256(b))
	}
	appendX, search := dir+"append.wasm", dir+"search.wasm"
	save := func(deny bool, rev, hash string) {
		t.Helper()
		call(deny, "data", "run", "counter", "--revision", rev, "--program", appendX, "--sha256", hash)
	}
	call(false, "data", "init", "--days", "2")
	save(true, "1", strings.Repeat("a", 64))
	save(false, "1", digest(appendX))
	save(true, "1", digest(appendX))
	save(false, "2", digest(appendX))
	call(false, "data", "get", "counter", "--out", dir+"answer")
	result, err := os.ReadFile(dir + "answer")
	if err != nil || string(result) != "xx" {
		t.Fatal("private snapshot round trip")
	}
	t.Log("verified isolated saved state, SHA-256 pin and stale revision")
	tool := func(deny bool, program string) {
		t.Helper()
		call(deny, "secret", "run", "token", "--program", program, "--sha256", digest(program), "--binding", "search", "--peer", peer)
	}
	call(false, "secret", "set", "token", "--file", dir+"token")
	tool(true, search)
	call(false, "secret", "grant", "token", "--binding", "search", "--peer", peer, "--for", "2m")
	tool(true, appendX)
	tool(false, search)
	call(false, "secret", "revoke", "token")
	tool(true, search)
	t.Log("verified approved tool, wrong output, missing and revoked grants")
}
