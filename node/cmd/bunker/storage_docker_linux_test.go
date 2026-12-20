//go:build integration && linux

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"bunker.local/node/internal/privatefs"
	"bunker.local/node/internal/records"
)

func storageLab(t *testing.T) {
	t.Helper()
	if os.Getenv("BUNKER_TEST_STORAGE") != "1" {
		t.Skip("requires the disposable Linux storage lab")
	}
	if os.Geteuid() == 0 || os.Getegid() == 0 || os.Getenv("HOME") != "/lab" ||
		os.Getenv("TMPDIR") != "/lab" || !privatefs.RuntimeDir("/lab") || os.Getenv("BUNKER_TEST_LINUX_LAB") != "" {
		t.Fatal("expected a disposable unprivileged storage profile")
	}
}

func storageLabWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("cannot create storage lab result")
	}
	_, err = f.Write(data)
	if f.Close() != nil || err != nil {
		t.Fatal("cannot save storage lab result")
	}
}

// Use an independent profile for terminal setup and recovery. No recovery
// words or private signer material are copied out of the disposable lab.
func TestStorageKit(t *testing.T) {
	storageLab(t)
	owner, _ := linuxTestOwner(t)
	var key [32]byte
	var status struct{ Daemon string }
	if !decodePin(owner, &key) || !records.ValidIssuer(key[:]) ||
		json.Unmarshal(linuxTestNode(t)(nil, "daemon", "status"), &status) != nil || status.Daemon != "off" {
		t.Fatal("invalid owner or setup daemon still active")
	}
	storageLabWrite(t, "/lab/owner", []byte(owner))
}

func storageLabArgs(t *testing.T) []string {
	t.Helper()
	input, err := privatefs.OpenFile("/lab/command")
	if err != nil {
		t.Fatal("missing storage test request")
	}
	defer input.Close()
	const maxRequest = 64 << 10
	st, err := input.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxRequest {
		t.Fatal("invalid storage test request")
	}
	buf, err := io.ReadAll(io.LimitReader(input, maxRequest+1))
	defer clear(buf)
	var args []string
	if err != nil || int64(len(buf)) != st.Size() || json.Unmarshal(buf, &args) != nil || len(args) < 2 || len(args) > 64 {
		t.Fatal("invalid storage arguments")
	}
	for _, arg := range args {
		flag, _, _ := strings.Cut(arg, "=")
		switch flag {
		case "--profile", "--node", "--vault":
			t.Fatal("unexpected override of the disposable lab profile")
		}
	}
	vault := linuxTestVault
	if os.Getenv("BUNKER_STORAGE_RESTORED") == "1" {
		vault = linuxTestRestored
	}
	args = append(args, "--vault", vault)
	return append([]string{"--json", "--node", "/lab/node"}, args...)
}

func TestStorageCommand(t *testing.T) {
	storageLab(t)
	args := storageLabArgs(t)
	deny := os.Getenv("BUNKER_STORAGE_DENY") == "1"
	result := linuxTestCLIExit(t, deny, func(expect func(string) string, enter func(string)) {
		expect("Owner passphrase: ")
		enter(linuxTestPhrase)
	}, args...)
	defer clear(result)
	if deny {
		storageLabWrite(t, "/lab/answer", []byte(`{"denied":true}`))
		return
	}
	if !json.Valid(result) || bytes.Contains(result, []byte(linuxTestPhrase)) {
		t.Fatal("unexpected storage CLI output")
	}
	storageLabWrite(t, "/lab/answer", result)
}
