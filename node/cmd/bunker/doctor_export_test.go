package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunker.local/node/internal/observe"
	"bunker.local/node/internal/rpc"
)

func TestDoctorUsesDaemonReport(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	node := projectNodeDir(t)
	startProjectNode(t, node)
	for _, path := range []string{"logs", "agents/0123456789abcdef/primary-1/logs", "sources/other/logs"} {
		dir := filepath.Join(node, path)
		r := observe.Open(observe.Options{Service: "node", Dir: dir, All: true})
		_, step := observe.Begin(observe.Into(t.Context(), r), "test.step")
		step.End("refused")
		r.Close()
		file := filepath.Join(dir, "steps.jsonl")
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		// The second copy conceals a path behind a duplicate JSON key.
		invalid := bytes.Replace(raw, []byte(`"name":"test.step"`), []byte(`"name":"/private/path","name":"test.step"`), 1)
		if bytes.Equal(raw, invalid) {
			t.Fatal("invalid fixture")
		}
		if err := os.WriteFile(file, append(raw, invalid...), 0600); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(t.TempDir(), "report.json")
	args := []string{"doctor", "--node", node, "--json", "--export", file}
	out, _, err := runProduct(t, args...)
	if err != nil || !strings.Contains(out, "3.0 GB free") || !strings.Contains(out, "1.0 GB free") {
		t.Fatal("not the node measurements", err, out)
	}
	raw, err := os.ReadFile(file)
	var r report
	if err != nil || len(raw) > rpc.MaxReportBytes || json.Unmarshal(raw, &r) != nil || r.OK || len(r.Records) != 2 ||
		bytes.Contains(raw, []byte("/private/path")) || bytes.Contains(raw, []byte(node)) {
		t.Fatal("invalid exported report", err, len(r.Records))
	}
	if info, err := os.Stat(file); err != nil || info.Mode() != 0600 {
		t.Fatal("report is not private")
	}
	if _, _, err := runProduct(t, args...); err == nil || !strings.Contains(err.Error(), "already there") {
		t.Fatal("overwrote a report")
	}
	if _, err := os.Stat(filepath.Join(node, "control.sock")); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorOfflineNoReport(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if _, _, err := runProduct(t, "doctor", "--node", dir, "--export", path); err == nil {
		t.Fatal("exported without the daemon")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("created a partial report")
	}
}
