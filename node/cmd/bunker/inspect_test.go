package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	pb "bunker.local/node/internal/rpc/controlv1"
)

func TestInspectLaunchProjection(t *testing.T) {
	d := &pb.Deployment{DeploymentId: "dep-" + strings.Repeat("a", 32), PlanSha256: bytes.Repeat([]byte{1}, 32), Revision: 4, Phase: "pending"}
	inspect := func() map[string]any {
		t.Helper()
		var out bytes.Buffer
		if err := writeDeployment(json.NewEncoder(&out), d); err != nil {
			t.Fatal(err)
		}
		if d.ReleaseSha256 == nil {
			want := `{"deployment_id":"` + d.DeploymentId + `","plan_sha256":"` + strings.Repeat("01", 32) +
				`","revision":"4","phase":"pending","ready":0,"retained_remote":0}` + "\n"
			if out.String() != want {
				t.Fatal("legacy inspect bytes changed")
			}
		}
		var result map[string]any
		if err := json.Unmarshal(out.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if result["deployment_id"] != d.DeploymentId || result["phase"] != "pending" || result["revision"] != "4" {
			t.Fatal("intent changed")
		}
		return result
	}
	if result := inspect(); len(result) != 6 || result["ready"] != float64(0) || result["retained_remote"] != float64(0) {
		t.Fatal("unexpected baseline")
	}
	d.ReleaseSha256 = bytes.Repeat([]byte{2}, 32)
	d.SelectionSha256 = bytes.Repeat([]byte{3}, 32)
	d.ActivationSha256 = bytes.Repeat([]byte{4}, 32)
	d.Ready, d.RetainedRemote = 3, 2
	d.ValidUntilMs = time.Now().UnixMilli() + 15000
	result := inspect()
	if result["launch_state"] != "prepared" || result["release_sha256"] != strings.Repeat("02", 32) ||
		result["selection_sha256"] != strings.Repeat("03", 32) || result["activation_sha256"] != strings.Repeat("04", 32) ||
		result["valid_until_ms"] != strconv.FormatInt(d.ValidUntilMs, 10) ||
		result["ready"] != float64(3) || result["retained_remote"] != float64(2) || len(result) != 11 {
		t.Fatal("wrong preparation details")
	}
	d.ApprovalSha256 = bytes.Repeat([]byte{5}, 32)
	if result := inspect(); result["launch_state"] != "committed" || result["approval_sha256"] != strings.Repeat("05", 32) ||
		result["ready"] != float64(3) || len(result) != 12 {
		t.Fatal("wrong commitment details")
	}
	d.ValidUntilMs = time.Now().UnixMilli()
	result = inspect()
	if _, reported := result["valid_until_ms"]; reported || result["ready"] != float64(0) || result["retained_remote"] != float64(0) ||
		result["launch_state"] != "committed" || result["approval_sha256"] != strings.Repeat("05", 32) {
		t.Fatal("stale launch claims or lost approval")
	}
	d.HandoverMs, d.ScheduleExpiresMs, d.ClockErrorMs = 253402100000000, 253402300799999, 86400000
	result = inspect()
	if result["handover_ms"] != "253402100000000" || result["schedule_expires_ms"] != "253402300799999" ||
		result["clock_error_ms"] != "86400000" || result["launch_state"] != "committed" ||
		result["ready"] != float64(0) || result["retained_remote"] != float64(0) || len(result) != 14 {
		t.Fatal("scheduled handover lost precision or exposed stale evidence")
	}
	d.ClockErrorMs = 0
	var out bytes.Buffer
	if err := writeDeployment(json.NewEncoder(&out), d); !errors.Is(err, errReply) || out.Len() != 0 {
		t.Fatal("exposed partial schedule")
	}
	d.ClockErrorMs = 86400000
	d.Phase = "cancelled"
	if err := writeDeployment(json.NewEncoder(&out), d); !errors.Is(err, errReply) || out.Len() != 0 {
		t.Fatal("exposed cancelled launch")
	}
}
