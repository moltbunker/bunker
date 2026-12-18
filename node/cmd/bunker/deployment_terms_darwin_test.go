//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"strings"
	"testing"

	pb "bunker.local/node/internal/rpc/controlv1"
)

func TestDeploymentSigning(t *testing.T) {
	for _, tt := range []struct {
		plan, prepare bool
		want          []string
	}{
		{false, false, []string{"Sign the release", "sign activation", "three clones"}},
		{true, false, []string{"Preview only", "No signatures"}},
		{false, true, []string{"unsigned release", "bunker resume"}},
	} {
		got := deploymentSigning(tt.plan, tt.prepare)
		for _, want := range tt.want {
			if !strings.Contains(got, want) {
				t.Errorf("plan=%t prepare=%t: missing %q in %q", tt.plan, tt.prepare, want, got)
			}
		}
	}
}

func TestDeploymentTermsFlags(t *testing.T) {
	c := deployControl(t, nil)
	for _, tt := range []struct {
		scope   string
		flags   []string
		seconds uint32
		memory  uint64
	}{
		{"deploy", nil, 30 * 86400, 512 << 20},
		{"deploy", []string{"--days", "3", "--tier", "performance"}, 3 * 86400, 4 << 30},
		{"deploy", []string{"--minutes", "15"}, 900, 512 << 20},
		{"legacy", []string{"--minutes", "15"}, 900, 512 << 20},
		{"legacy", []string{"--tier", "standard"}, 3600, 1 << 30},
		{"legacy", []string{"--minutes", "61"}, 0, 0},
		{"legacy", []string{"--minutes", "0"}, 0, 0},
		{"deploy", []string{"--days", "0"}, 0, 0},
		{"deploy", []string{"--tier="}, 0, 0},
		{"deploy", []string{"--minutes", "0"}, 0, 0},
		{"deploy", []string{"--days", "1", "--minutes", "15"}, 0, 0},
	} {
		cmd := deployCommand(&product{})
		if tt.scope == "legacy" {
			cmd = deployAgentCommand(noAgentControl(t), nil)
		}
		if err := cmd.ParseFlags(tt.flags); err != nil {
			t.Fatal(err)
		}
		tier, _ := cmd.Flags().GetString("tier")
		days, _ := cmd.Flags().GetUint32("days")
		minutes, _ := cmd.Flags().GetUint32("minutes")
		q, err := deploymentOptions(cmd, tt.scope, tier, days, minutes)
		if tt.seconds == 0 {
			if err == nil {
				t.Fatal("accepted invalid flags", tt)
			}
			continue
		}
		if err != nil {
			t.Fatal(tt, err)
		}
		if len(tt.flags) == 0 && (q.Tier != "" || q.Days != 0 || q.Minutes != 0) {
			t.Fatal("CLI applied a default", q)
		}
		r, err := c.deploymentTerms(t.Context(), q)
		if err != nil || r.Seconds != tt.seconds || r.MemoryBytes != tt.memory {
			t.Fatal(tt, r, err)
		}
	}
	trial, err := c.deploymentTerms(t.Context(), &pb.DeploymentTermsRequest{Scope: "trial"})
	if err != nil || trial.Seconds != 900 || trial.MemoryBytes != 512<<20 {
		t.Fatal("trial", trial, err)
	}
}
