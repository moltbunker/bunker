package api

import (
	"net"
	"os"
	"testing"
)

// A node that closes a connection at once, as one at its connection limit
// does, still counts as running. No listener means off.
func TestReachable(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bunker-reach-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if Reachable(dir) || Reachable("relative") || Reachable(dir+"/missing") {
		t.Fatal("a folder without a node counts as running")
	}
	ep, err := locate(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", ep.path)
	if err != nil || os.Chmod(ep.path, 0600) != nil {
		t.Fatal("listen", err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if !Reachable(dir) {
		t.Fatal("a node that closes connections at once counts as off")
	}
	l.Close()
	if Reachable(dir) {
		t.Fatal("a stopped node counts as running")
	}
}
