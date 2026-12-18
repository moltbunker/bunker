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

func TestDeploymentHandoverWire(t *testing.T) {
	d := preparedDeployment(time.Now())
	d.Ready, d.RetainedRemote, d.ValidUntilMs = 0, 0, 0
	legacy, err := proto.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	// A prepared schedule remains inspectable after its service interval.
	// These are the smallest valid values for unambiguous handover.
	d.HandoverMs, d.ScheduleExpiresMs, d.ClockErrorMs = 1, 4, 1
	want := append(bytes.Clone(legacy), 12<<3, 1, 13<<3, 4, 14<<3, 1)
	buf, err := (controlCodec{}).Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	defer buf.Free()
	if !bytes.Equal(buf.Materialize(), want) {
		t.Fatal("unexpected schedule fields")
	}
	for _, raw := range [][]byte{legacy, want} {
		var out v1.Deployment
		if err := DecodeControl(raw, &out); err != nil {
			t.Fatal(err)
		}
		got, err := proto.Marshal(&out)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatal("changed deployment bytes", err)
		}
	}
	for _, bad := range [][]byte{
		append(bytes.Clone(legacy), 12<<3, 0),
		append(bytes.Clone(want), 14<<3, 1),
	} {
		if err := DecodeControl(bad, &v1.Deployment{}); err == nil {
			t.Fatal("accepted noncanonical schedule")
		}
	}
}

func TestDeploymentHandoverClaimBoundary(t *testing.T) {
	now := time.UnixMilli(1800000000000)
	d := preparedDeployment(now)
	d.ClockErrorMs = 86400000
	d.HandoverMs = d.ValidUntilMs + d.ClockErrorMs
	d.ScheduleExpiresMs = 253402300799999
	for _, committed := range []bool{false, true} {
		if committed {
			d.ApprovalSha256 = bytes.Repeat([]byte{5}, 32)
		}
		got, err := DeploymentSnapshot(d, now)
		if err != nil || !proto.Equal(got, d) {
			t.Fatal("rejected last permitted evidence deadline", err)
		}
		reply := &v1.LaunchSnapshot{Deployment: d, Generation: math.MaxUint64, RequestId: strings.Repeat("a", 128)}
		if desktop, err := launchSnapshot(reply, now); err != nil || !proto.Equal(desktop, reply) {
			t.Fatal("rejected scheduled desktop snapshot", err)
		}
		at := time.UnixMilli(d.ValidUntilMs)
		expired, err := DeploymentSnapshot(d, at)
		want := proto.Clone(d).(*v1.Deployment)
		want.Ready, want.RetainedRemote, want.ValidUntilMs = 0, 0, 0
		if err != nil || !proto.Equal(expired, want) || d.Ready == 0 {
			t.Fatal("stale counts or lost schedule", err)
		}
		// An invalid proof interval must be rejected before expiry pruning.
		late := proto.Clone(d).(*v1.Deployment)
		late.ValidUntilMs++
		for _, check := range []time.Time{at, at.Add(time.Millisecond)} {
			if got, err := DeploymentSnapshot(late, check); got != nil || !errors.Is(err, ErrControl) {
				t.Fatal("claims crossed cutover margin", err)
			}
		}
	}
}

func TestDeploymentHandoverRejectsInvalidSchedule(t *testing.T) {
	for name, edit := range map[string]func(*v1.Deployment){
		"unprepared":          func(d *v1.Deployment) { d.ReleaseSha256, d.SelectionSha256, d.ActivationSha256 = nil, nil, nil },
		"missing activation":  func(d *v1.Deployment) { d.ActivationSha256 = nil },
		"missing selection":   func(d *v1.Deployment) { d.SelectionSha256 = nil },
		"missing handover":    func(d *v1.Deployment) { d.HandoverMs = 0 },
		"missing expiry":      func(d *v1.Deployment) { d.ScheduleExpiresMs = 0 },
		"missing bound":       func(d *v1.Deployment) { d.ClockErrorMs = 0 },
		"negative handover":   func(d *v1.Deployment) { d.HandoverMs = -1 },
		"negative expiry":     func(d *v1.Deployment) { d.ScheduleExpiresMs = math.MinInt64 },
		"negative bound":      func(d *v1.Deployment) { d.ClockErrorMs = math.MinInt64 },
		"expiry beyond UTC":   func(d *v1.Deployment) { d.ScheduleExpiresMs = 253402300800000 },
		"excessive bound":     func(d *v1.Deployment) { d.ClockErrorMs = 86400001 },
		"overflow bound":      func(d *v1.Deployment) { d.ClockErrorMs = math.MaxInt64 },
		"reversed":            func(d *v1.Deployment) { d.HandoverMs = d.ScheduleExpiresMs + 1 },
		"no interval":         func(d *v1.Deployment) { d.HandoverMs = d.ScheduleExpiresMs },
		"exact margins":       func(d *v1.Deployment) { d.ScheduleExpiresMs = d.HandoverMs + 2*d.ClockErrorMs },
		"overlapping margins": func(d *v1.Deployment) { d.ScheduleExpiresMs = d.HandoverMs + 2*d.ClockErrorMs - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			d := preparedDeployment(time.Now())
			d.Ready, d.RetainedRemote, d.ValidUntilMs = 0, 0, 0
			d.HandoverMs, d.ScheduleExpiresMs, d.ClockErrorMs = 1800000000000, 1801000000000, 500
			edit(d)
			if _, err := (controlCodec{}).Marshal(d); !errors.Is(err, ErrControl) {
				t.Fatal("sent invalid handover", err)
			}
			raw, err := proto.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			out := &v1.Deployment{DeploymentId: "untouched"}
			if err := DecodeControl(raw, out); !errors.Is(err, ErrControl) || out.DeploymentId != "untouched" {
				t.Fatal("invalid handover exposed", err)
			}
			reply := &v1.LaunchSnapshot{Deployment: d, Generation: 1, RequestId: "id"}
			if got, err := launchSnapshot(reply, time.Now()); got != nil || !errors.Is(err, ErrControl) {
				t.Fatal("invalid desktop snapshot", err)
			}
		})
	}
}
