package main

import (
	"testing"

	pb "bunker.local/node/internal/rpc/controlv1"
)

func TestLinuxChecksDelegation(t *testing.T) {
	r := &pb.DiagnosticsReply{SandboxKnown: true, Worker: true, Namespaces: true}
	check := func(ok bool) {
		t.Helper()
		got := linuxChecks(r)
		if len(got) != 3 || !got[0].OK || !got[1].OK || got[2].Name != "Limits" || got[2].OK != ok {
			t.Fatal(got)
		}
	}
	check(false)
	r.DelegationKnown = true
	check(false)
	r.Delegated = true
	check(true)
}
