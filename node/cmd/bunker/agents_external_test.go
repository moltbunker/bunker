package main

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/records"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
)

func TestExternalDraft(t *testing.T) {
	raw, err := os.ReadFile("../../../tests/fixtures/wasm-release-v3.hex")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := records.DecodeUnsigned[wasmapp.Release](payload)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(r.Issued, 0)
	r.Endpoints[2] = "/ip4/127.0.0.1/tcp/4102"
	r.Spares[1].Endpoint = "/ip4/127.0.0.1/tcp/4104"
	payload, err = r.Payload(now)
	if err != nil {
		t.Fatal(err)
	}
	d := agentDeployment{request: "release-1", owner: r.Owner, component: r.Component, receipt: r.Receipt, input: r.Probe, seconds: uint32(r.Expires - r.Issued), memory: r.Memory}
	a := &pb.Agent{Id: r.Agent[:], CreatedUnix: uint64(r.Issued), ExpiresUnix: uint64(r.Expires), Routes: r.Routes}
	for i := range r.Providers {
		c := &pb.Clone{Slot: uint32(i + 1), Provider: r.Providers[i][:]}
		if s, ok := r.SpareFor(uint64(i + 1)); ok {
			c.Spare = s.Key[:]
		}
		a.Clones = append(a.Clones, c)
	}
	draft := &pb.PreparedAgent{RequestId: d.request, Agent: a, ReleasePayload: payload}
	if _, err := reviewPublicDraft(d, draft, now); err != nil {
		t.Fatal(err)
	}
	r.Spares[1].Endpoint = "/ip4/10.0.0.1/tcp/4104"
	draft.ReleasePayload, err = r.Payload(now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reviewPublicDraft(d, draft, now); err == nil {
		t.Fatal("remote spare appeared in a local release")
	}
	draft.ReleasePayload = payload
	for _, alter := range []func(*agentDeployment){
		func(x *agentDeployment) { x.request = "another" },
		func(x *agentDeployment) { x.nodes = true },
		func(x *agentDeployment) { x.seconds++ },
		func(x *agentDeployment) { x.memory *= 2 },
		func(x *agentDeployment) { x.component[0]++ },
		func(x *agentDeployment) { x.receipt[0]++ },
		func(x *agentDeployment) { x.owner[0]++ },
		func(x *agentDeployment) { x.input = []byte("other") },
	} {
		other := d
		alter(&other)
		if _, err := reviewPublicDraft(other, draft, now); !errors.Is(err, errAgentState) {
			t.Fatal("accepted a different decision")
		}
	}
	if _, err := reviewPublicDraft(d, draft, time.Unix(r.Expires, 0)); err == nil {
		t.Fatal("accepted an expired decision")
	}
	a.Clones[1].Provider = a.Clones[0].Provider
	if _, err := reviewPublicDraft(d, draft, now); err == nil {
		t.Fatal("accepted another clone")
	}
	if _, err := reviewPublicDraft(d, nil, now); err == nil {
		t.Fatal("missing response")
	}
}

func TestExternalFlags(t *testing.T) {
	dir := t.TempDir()
	pin := strings.Repeat("12", 32)
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(filepath.Join(dir, "approval"), []byte(pin), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("approval", link); err != nil {
		t.Fatal(err)
	}
	base := []string{"prepare", dir, "--name", "shift", "--owner", pin, "--sha256", pin, "--receipt-sha256", pin, "--input", "xyz", "--request-id", "op.1"}
	for _, args := range [][]string{
		base, append(base, "--public", "--days", "0"), append(base, "--public", "--tier", "huge"),
		append(base, "--public", "--minutes", "1", "--days", "1"),
		append(base, "--public", "--owner", pin), append(base[:len(base)-1:len(base)-1], "bad id", "--public"),
		{"activate", pin, "--release", pin, "--approval", link},
		{"enroll", pin, "--release", pin, "--approval", "relative"},
		{"prove", pin, "--release", "wrong"},
	} {
		out, _, err := runProduct(t, append([]string{"agents", "--profile", dir}, args...)...)
		if err == nil || errors.Is(err, errNodeOffline) || out != "" {
			t.Fatalf("expected refusal before contacting the daemon: %v %v", args, err)
		}
	}
}
