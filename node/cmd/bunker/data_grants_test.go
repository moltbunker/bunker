//go:build darwin || linux

package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"strings"
	"testing"

	"bunker.local/node/internal/agentdata"
	pb "bunker.local/node/internal/rpc/controlv1"
	"github.com/spf13/cobra"
)

func TestDataGrantPlans(t *testing.T) {
	a := &pb.Agent{Owner: parseStorageID(storageTestOwner), DataNodes: 4}
	var boxes [][32]byte
	for range a.DataNodes {
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		boxes = append(boxes, [32]byte(private.PublicKey().Bytes()))
	}
	holders := agentdata.HolderArg(boxes)
	plan := &pb.AgentDataPlan{Network: "wasm", Epoch: 1, IssuedUnix: 1000, Holders: holders}
	if !validDataPlan(a, plan, true, 1300) || validDataPlan(a, plan, true, 1301) || validDataPlan(a, plan, true, 999) ||
		validDataPlan(a, plan, false, 1000) || validDataPlan(a, nil, true, 1000) {
		t.Fatal("plan scope or freshness")
	}
	for _, bad := range []string{"", "-", holders[:192], holders[64:] + holders[:64], holders[:64] + holders[:192], strings.Repeat("0", 256), strings.ToUpper(holders)} {
		plan.Holders = bad
		if validDataPlan(a, plan, true, 1000) {
			t.Fatal("invalid holder set authorized")
		}
	}
	plan.Holders = holders
	plan.Network = "test"
	if validDataPlan(a, plan, true, 1000) {
		t.Fatal("wrong network")
	}
	plan.Network = "wasm"
	a.DataEpoch = 1
	a.DataHolders = 4
	plan.Epoch = 2
	if validDataPlan(a, plan, false, 1000) || validDataPlan(a, plan, true, 1000) {
		t.Fatal("expected an empty set for seal")
	}
	plan.Holders = "-"
	if !validDataPlan(a, plan, false, 1000) {
		t.Fatal("valid withdrawal refused")
	}
	plan.Epoch = 1
	if validDataPlan(a, plan, false, 1000) {
		t.Fatal("stale epoch accepted")
	}
}

func TestStorageAuthorityRequiresForegroundInput(t *testing.T) {
	cmd := new(cobra.Command)
	cmd.SetContext(t.Context())
	cmd.SetIn(strings.NewReader("synthetic passphrase\n"))
	owner := [32]byte(parseStorageID(storageTestOwner))
	id := [32]byte{1}
	if a, err := storageAuthority(cmd, "", owner, id); err == nil || a != nil {
		t.Fatal("storage keys released to a pipe")
	}
	if approval, err := storageGrant(cmd, "", owner, id, 1, 1, "-"); err == nil || approval != nil {
		t.Fatal("grant signed through a pipe")
	}
}
