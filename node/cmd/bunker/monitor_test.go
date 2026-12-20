package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	pb "bunker.local/node/internal/rpc/controlv1"
)

func monitorFixture() *pb.AgentList {
	a := &pb.Agent{
		Name: "hidden-name", Id: bytes.Repeat([]byte{0xab}, 32), Release: bytes.Repeat([]byte{0xcd}, 32),
		State: pb.Agent_STATE_SERVING, DataNodes: 4, Source: "hidden-source", Routes: []string{"hidden-route"},
		ExpiresUnix: uint64(time.Now().Add(8 * 24 * time.Hour).Unix()),
	}
	for i := range 3 {
		a.Clones = append(a.Clones, &pb.Clone{Slot: uint32(i + 1), State: pb.Clone_STATE_SERVING})
	}
	return &pb.AgentList{Profile: "hidden-profile", Generation: 7, Agents: []*pb.Agent{a}}
}

func TestMonitorRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var out bytes.Buffer
		m := cloneMonitor{target: "hidden-name", nodes: true}
		var times []time.Duration
		start := time.Now()
		read := func(ctx context.Context) (*pb.AgentList, error) {
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 3*time.Second {
				t.Fatal("snapshot has no time limit")
			}
			times = append(times, time.Since(start)/time.Second)
			list := monitorFixture()
			switch len(times) {
			case 1:
				return list, nil
			case 2:
				list.Agents[0].State = pb.Agent_STATE_DEGRADED
				list.Agents[0].Clones[1].State = pb.Clone_STATE_FAILED
			case 3, 4, 5:
				return nil, errNodeOffline
			default:
				list.Generation++
			}
			return list, nil
		}
		err := m.run(t.Context(), read, 10*time.Second, time.Second, &out, true)
		if !errors.Is(err, errMonitorHealth) || !slices.Equal(times, []time.Duration{0, 1, 2, 3, 5, 9, 10}) {
			t.Fatal("failed to back off and resume", err, times)
		}
		if strings.Contains(out.String(), "hidden-") || strings.Contains(out.String(), "abababab") ||
			strings.Contains(out.String(), "cdcdcdcd") || strings.Contains(out.String(), errNodeOffline.Error()) {
			t.Fatal("evidence exposed agent details or a raw error")
		}
		dec := json.NewDecoder(&out)
		for i, state := range []string{"healthy", "degraded", "daemon_unreachable", "daemon_unreachable", "daemon_unreachable", "healthy", "healthy"} {
			var sample cloneSample
			if err := dec.Decode(&sample); err != nil || sample.State != state ||
				sample.BootChanged != (i == 5) || sample.Recovered != (i == 5) || i == 1 && sample.Serving != 2 {
				t.Fatal(i, sample, err)
			}
		}
		var summary cloneSummary
		if err := dec.Decode(&summary); err != nil || summary != (cloneSummary{"summary", 7, 4, 1, 1, "healthy", true}) {
			t.Fatal(summary, err)
		}
	})
}

func TestMonitorPinsRelease(t *testing.T) {
	m := cloneMonitor{target: "hidden-name", nodes: true}
	list := monitorFixture()
	agent := list.Agents[0]
	check := func(want string) {
		t.Helper()
		if got := m.sample(list, nil); got.State != want {
			t.Fatal(want, got)
		}
	}
	check("healthy")
	agent.Clones[2].Replacement = true
	check("replacement")
	agent.Clones[2].Replacement = false
	agent.DataNodes = 0
	check("placement_mismatch")
	agent.DataNodes = 4
	agent.Release[0]++
	check("changed")
	agent.Release[0]--
	agent.Id[0]++
	check("changed")
	agent.Id[0]--
	agent.ExpiresUnix = uint64(time.Now().Unix())
	check("expired")
	list.Agents = nil
	check("missing")
}

func TestMonitorWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := cloneMonitor{target: "hidden-name", nodes: true}
		list := monitorFixture()
		calls := 0
		start := time.Now()
		read := func(context.Context) (*pb.AgentList, error) {
			calls++
			return list, nil
		}
		const week = 7 * 24 * time.Hour
		if err := m.run(t.Context(), read, week, 30*time.Second, io.Discard, true); err != nil ||
			time.Since(start) != week || calls != 20161 {
			t.Fatal("unexpected virtual seven-day run", calls, err)
		}
		timeout := func(ctx context.Context) (*pb.AgentList, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		var out bytes.Buffer
		if err := m.run(t.Context(), timeout, 0, time.Second, &out, true); !errors.Is(err, errMonitorHealth) ||
			time.Since(start) != week+3*time.Second || !strings.Contains(out.String(), "timeout") {
			t.Fatal("probe was not bounded", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Second, cancel)
		out.Reset()
		if err := m.run(ctx, read, week, time.Minute, &out, true); !errors.Is(err, context.Canceled) ||
			!strings.Contains(out.String(), `"complete":false`) || calls != 20162 {
			t.Fatal("did not stop between checks", calls, err)
		}
	})
}

func TestMonitorOffline(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "absent")
	out, _, err := runProduct(t, "--node", dir, "monitor", "hidden-name", "--json")
	if !errors.Is(err, errMonitorHealth) || !strings.Contains(out, "daemon_unreachable") ||
		strings.Contains(out, "hidden-name") || strings.Contains(out, dir) {
		t.Fatal("unexpected preflight", err, out)
	}
	for _, args := range [][]string{{"--duration", "-1s"}, {"--duration", "9000h"}, {"--interval", "0s"}} {
		if _, _, err := runProduct(t, append([]string{"monitor", "hidden-name"}, args...)...); err == nil || errors.Is(err, errMonitorHealth) {
			t.Fatal("accepted invalid monitor limits", args)
		}
	}
}
