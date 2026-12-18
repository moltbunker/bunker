package rpc

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func preparedDeployment(now time.Time) *v1.Deployment {
	return &v1.Deployment{
		DeploymentId: "dep-" + strings.Repeat("a", 32), Phase: "pending", Revision: 4,
		PlanSha256: bytes.Repeat([]byte{1}, 32), ReleaseSha256: bytes.Repeat([]byte{2}, 32),
		SelectionSha256: bytes.Repeat([]byte{3}, 32), ActivationSha256: bytes.Repeat([]byte{4}, 32),
		Ready: 2, RetainedRemote: 2, ValidUntilMs: now.UnixMilli() + 15000,
	}
}

func TestDeploymentSnapshotWindow(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	d := preparedDeployment(now)
	for _, at := range []time.Time{now, now.Add(15*time.Second - time.Nanosecond)} {
		if got, err := DeploymentSnapshot(d, at); err != nil || !proto.Equal(got, d) {
			t.Fatal("valid snapshot changed", err)
		}
	}
	if got, err := DeploymentSnapshot(d, now.Add(-time.Nanosecond)); got != nil || !errors.Is(err, ErrControl) {
		t.Fatal("accepted excessive proof interval")
	}
	d.ApprovalSha256 = bytes.Repeat([]byte{5}, 32)
	d.Ready = 3
	expired := proto.Clone(d).(*v1.Deployment)
	expired.Ready, expired.RetainedRemote, expired.ValidUntilMs = 0, 0, 0
	got, err := DeploymentSnapshot(d, now.Add(15*time.Second))
	if err != nil || !proto.Equal(got, expired) || d.Ready != 3 || d.ValidUntilMs == 0 {
		t.Fatal("expired proofs exposed or modified in place", err)
	}
}

func TestDeploymentControlRoundTrip(t *testing.T) {
	codec := controlCodec{}
	d := preparedDeployment(time.Now())
	for _, committed := range []bool{false, true} {
		if committed {
			d.ApprovalSha256 = bytes.Repeat([]byte{5}, 32)
		}
		buf, err := codec.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var got v1.Deployment
		err = codec.Unmarshal(buf, &got)
		buf.Free()
		if err != nil || !proto.Equal(d, &got) {
			t.Fatal("deployment changed during round trip", err)
		}
	}
	// Check both sides of the codec. A packet can expire after encoding.
	d.ValidUntilMs = time.Now().UnixMilli()
	raw, err := proto.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var decoded v1.Deployment
	if err = DecodeControl(raw, &decoded); err != nil || decoded.Ready != 0 || decoded.RetainedRemote != 0 || decoded.ValidUntilMs != 0 ||
		!bytes.Equal(decoded.ApprovalSha256, d.ApprovalSha256) {
		t.Fatal("stale claim exposed or approval lost", err)
	}
	buf, err := codec.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Free()
	expected, err := proto.Marshal(&decoded)
	if err != nil || !bytes.Equal(expected, buf.Materialize()) || d.Ready != 2 {
		t.Fatal("expired proof transmitted or caller mutated", err)
	}
	// Canonicality applies to the actual input, including expired fields.
	if err := DecodeControl(append(raw, 11<<3, 1), &decoded); err == nil {
		t.Fatal("accepted duplicate deadline")
	}
}

func TestDeploymentControlRejectsInvalidStatus(t *testing.T) {
	for name, edit := range map[string]func(*v1.Deployment){
		"id":                   func(d *v1.Deployment) { d.DeploymentId = "other" },
		"revision":             func(d *v1.Deployment) { d.Revision = 0 },
		"cancelled":            func(d *v1.Deployment) { d.Phase = "cancelled" },
		"phase":                func(d *v1.Deployment) { d.Phase = "committed" },
		"missing plan":         func(d *v1.Deployment) { d.PlanSha256 = nil },
		"release":              func(d *v1.Deployment) { d.ReleaseSha256 = nil },
		"short selection":      func(d *v1.Deployment) { d.SelectionSha256 = d.SelectionSha256[:31] },
		"activation":           func(d *v1.Deployment) { d.ActivationSha256 = nil },
		"zero selection":       func(d *v1.Deployment) { clear(d.SelectionSha256) },
		"empty approval":       func(d *v1.Deployment) { d.ApprovalSha256 = []byte{} },
		"zero approval":        func(d *v1.Deployment) { d.ApprovalSha256 = make([]byte, 32) },
		"same pins":            func(d *v1.Deployment) { d.ActivationSha256 = d.ReleaseSha256 },
		"same approval":        func(d *v1.Deployment) { d.ApprovalSha256 = d.SelectionSha256 },
		"missing deadline":     func(d *v1.Deployment) { d.ValidUntilMs = 0 },
		"negative deadline":    func(d *v1.Deployment) { d.ValidUntilMs = -1 },
		"excessive deadline":   func(d *v1.Deployment) { d.ValidUntilMs = math.MaxInt64 },
		"too few ready":        func(d *v1.Deployment) { d.Ready = 1 },
		"too many ready":       func(d *v1.Deployment) { d.Ready = 4 },
		"one retention":        func(d *v1.Deployment) { d.RetainedRemote = 1 },
		"local retention":      func(d *v1.Deployment) { d.RetainedRemote = 3 },
		"stale invalid claims": func(d *v1.Deployment) { d.ValidUntilMs = 1; d.Ready = 0 },
		"counts alone":         func(d *v1.Deployment) { d.ReleaseSha256 = nil; d.SelectionSha256 = nil; d.ActivationSha256 = nil },
		"deadline alone":       func(d *v1.Deployment) { d.Ready = 0; d.RetainedRemote = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			d := preparedDeployment(time.Now())
			edit(d)
			if _, err := (controlCodec{}).Marshal(d); !errors.Is(err, ErrControl) {
				t.Fatal("encoded invalid status", err)
			}
			raw, err := proto.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			out := &v1.Deployment{DeploymentId: "untouched"}
			if err = DecodeControl(raw, out); !errors.Is(err, ErrControl) || out.DeploymentId != "untouched" {
				t.Fatal("exposed invalid status", err)
			}
		})
	}
}
