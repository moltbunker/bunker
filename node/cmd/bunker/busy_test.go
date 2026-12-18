package main

import (
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// busyNode stands in for a node at its connection limit: it accepts a
// connection and closes it at once.
func busyNode(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bk-busy-")
	if err != nil || os.Chmod(dir, 0700) != nil {
		t.Fatal("create disposable profile")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	key := make([]byte, 32)
	rand.Read(key)
	if os.WriteFile(filepath.Join(dir, "control-cli.key"), key, 0600) != nil {
		t.Fatal("write key")
	}
	l, err := net.Listen("unix", filepath.Join(dir, "control.sock"))
	if err != nil || os.Chmod(filepath.Join(dir, "control.sock"), 0600) != nil {
		t.Fatal("listen", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return dir
}

// A busy node is running. Status says it is busy, and the doctor must not
// tell the owner that it is off and should be started.
func TestBusyNodeIsNotOff(t *testing.T) {
	dir := busyNode(t)
	_, _, err := runProduct(t, "status", "--json", "--node", dir)
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("status of a busy node: %v", err)
	}
	out, _, err := runProduct(t, "doctor", "--json", "--node", dir)
	if err != nil {
		t.Fatal(err)
	}
	var report struct{ Checks []check }
	if json.Unmarshal([]byte(out), &report) != nil || len(report.Checks) == 0 {
		t.Fatalf("doctor output: %q", out)
	}
	if daemon := report.Checks[0]; daemon.Name != "Daemon" || daemon.Text == "off" {
		t.Fatalf("doctor calls a busy node off: %+v", daemon)
	}
}

// When the node stops answering, the view says when it last confirmed and
// what it confirmed then: the agents that were alive, not that it is off.
func TestScreenSaysWhatItLastConfirmed(t *testing.T) {
	now := time.Now()
	// The state runScreen keeps after the node answered once with one agent
	// alive, then stopped answering.
	s := &screen{asked: true, confirmed: now.Add(-3 * time.Second),
		state: nodeView{Daemon: "off", Agents: 1, AgentsAlive: 1, ClonesAlive: 3, ClonesTotal: 3}}
	top := strings.Join(s.top(now), "\n")
	if !strings.Contains(top, "Last confirmed at "+s.confirmed.Format("15:04:05")) {
		t.Fatalf("no time of the last confirmation:\n%s", top)
	}
	if !strings.Contains(top, "1 agent is alive") || strings.Contains(top, "node is off") {
		t.Fatalf("the view doesn't say what it last confirmed:\n%s", top)
	}
}
