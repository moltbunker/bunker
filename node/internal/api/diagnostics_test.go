package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"bunker.local/node/internal/observe"
	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

func TestDiagnosticsAccess(t *testing.T) {
	f := authSetup(t)
	var key secret
	rand.Read(key[:])
	f.server.keys["lifecycle"] = key
	for _, role := range []string{"cli", "desktop", "lifecycle"} {
		for method, q := range map[string]rpc.ControlRequest{
			v1.Control_GetDiagnostics_FullMethodName: &v1.DiagnosticsRequest{Header: f.header()},
			v1.Control_GetReportPage_FullMethodName:  &v1.ReportRequest{Header: f.header()},
		} {
			f.sign(t, role, method, q)
			if _, err := f.server.authorize(f.ctx, method, q); (err == nil) != (role == "cli") {
				t.Errorf("%s %s access %v", role, method, err)
			}
		}
	}
	c := &control{auth: f.server, cfg: Config{Diagnostics: func(ctx context.Context) (*v1.DiagnosticsReply, error) {
		return &v1.DiagnosticsReply{MemoryKnown: true, MemoryFree: 4 << 30}, nil
	}}}
	q := &v1.DiagnosticsRequest{Header: f.header()}
	ctx := context.WithValue(t.Context(), roleKey{}, "cli")
	r, err := c.GetDiagnostics(ctx, q)
	if err != nil || checkDiagnosticsReply(q, r, f.server.generation) != nil || checkDiagnosticsReply(q, r, f.server.generation+1) == nil {
		t.Fatal("diagnostics generation", err)
	}
	r.MemoryKnown = false
	if rpc.CheckDiagnosticsReply(r) == nil {
		t.Fatal("unknown memory had a value")
	}
	r.MemoryKnown = true
	r.System = "darwin"
	r.Recipes = []string{"c", "c"}
	if rpc.CheckDiagnosticsReply(r) == nil {
		t.Fatal("repeated recipe")
	}
	r.Recipes = []string{"../other"}
	if rpc.CheckDiagnosticsReply(r) == nil {
		t.Fatal("unsafe recipe")
	}
	r.System = "linux"
	r.Recipes = nil
	r.Namespaces = true
	if rpc.CheckDiagnosticsReply(r) == nil {
		t.Fatal("unknown sandbox had a positive result")
	}
}

func TestDiagnosticsPageSnapshot(t *testing.T) {
	f := authSetup(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.WithValue(f.ctx, roleKey{}, "cli"), callerKey{}, "caller")
	c := &control{auth: f.server, cfg: Config{Dir: dir}}
	q := &v1.ReportRequest{Header: f.header()}
	logs := filepath.Join(dir, "logs")
	r := observe.Open(observe.Options{Service: "node", Dir: logs, All: true})
	_, step := observe.Begin(observe.Into(ctx, r), "diagnostic.step")
	step.End("refused")
	r.Close()
	file := filepath.Join(logs, "steps.jsonl")
	line, err := os.ReadFile(file)
	if err != nil || len(line) == 0 {
		t.Fatal(err)
	}
	total := rpc.MaxReportPage/len(line) + 1
	if err := os.WriteFile(file, bytes.Repeat(line, total), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := c.GetReportPage(ctx, q)
	if err != nil || !first.More || checkReportPage(q, first, f.server.generation) != nil {
		t.Fatal("invalid first page", err)
	}
	if err := os.WriteFile(file, []byte("discarded\n"), 0600); err != nil {
		t.Fatal(err)
	}
	q.Page = 1
	q.Snapshot = first.Snapshot
	if _, err := c.GetReportPage(context.WithValue(ctx, callerKey{}, "another"), q); err == nil {
		t.Fatal("changed caller")
	}
	q.Snapshot[0] ^= 1
	if _, err := c.GetReportPage(ctx, q); err == nil {
		t.Fatal("changed token")
	}
	q.Snapshot[0] ^= 1
	last, err := c.GetReportPage(ctx, q)
	if err != nil || last.More || checkReportPage(q, last, f.server.generation) != nil || !bytes.Equal(last.Records, line) {
		t.Fatal("snapshot changed between pages", err)
	}
	if _, err := c.GetReportPage(ctx, q); err == nil {
		t.Fatal("retained completed snapshot")
	}
	last.Records = []byte("raw output\n")
	if rpc.CheckReportPage(last) == nil {
		t.Fatal("raw records")
	}
}
