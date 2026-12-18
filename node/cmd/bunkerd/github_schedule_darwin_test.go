//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/api"
	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/testkit"
	"bunker.local/node/internal/wasmapp"
)

type scheduledTransport func(*http.Request) (*http.Response, error)

func (f scheduledTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Write a stopped, signed deployment without allocating ports, launching
// workers or asking an owner. Reopening it exercises the real startup path.
func followedDeployment(t *testing.T, f agentFixture, source string) ([32]byte, [32]byte) {
	t.Helper()
	id := sha256.Sum256([]byte("followed deployment"))
	dir := agentDir(filepath.Join(f.profile, agentFolder), id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	r, _, err := agentRelease(t.Context(), f.request("scheduled", 8*3600), id)
	if err != nil {
		t.Fatal(err)
	}
	r.Issued = time.Now().Unix()
	r.Expires = r.Issued + 8*3600
	member := func() string { return hex.EncodeToString(testkit.NewSigner(t).Public) }
	keys := fleetKeys{Reader: member(), Observer: member()}
	for i := range r.Providers {
		keys.Providers[i], keys.Spares[i] = member(), member()
		r.Providers[i], _ = wasmapp.Digest(keys.Providers[i])
		r.Endpoints[i] = fmt.Sprintf("/ip4/127.0.0.1/tcp/881%d", i)
		spare, _ := wasmapp.Digest(keys.Spares[i])
		r.Spares = append(r.Spares, wasmapp.Spare{Slot: uint64(i + 1), Key: spare, Endpoint: fmt.Sprintf("/ip4/127.0.0.1/tcp/882%d", i)})
	}
	raw, err := r.Payload(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	activation, err := r.Activation(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	release := sha256.Sum256(raw)
	record := agentRecord{Version: 1, ID: fleetHex(id), Name: "shift", Source: source, Owner: fleetHex(r.Owner), Component: fleetHex(r.Component),
		Release: fleetHex(release), Routes: r.Routes, Payload: raw, Created: r.Issued, Expires: r.Expires}
	for name, value := range map[string]any{agentRecordFile: record, "members.json": keys} {
		data, err := json.Marshal(value)
		if err != nil || saveFleetFile(t.Context(), dir, name, data) != nil {
			t.Fatal("write signed fixture")
		}
	}
	if err := enrollFleet(t.Context(), dir, record.Release, record.Owner, f.seal(t, f.key, raw)); err != nil {
		t.Fatal(err)
	}
	if err := saveFleetFile(t.Context(), dir, "activation.hex", []byte(hex.EncodeToString(f.seal(t, f.key, activation)))); err != nil {
		t.Fatal(err)
	}
	return id, release
}

func TestScheduledUpdatesWithoutCLI(t *testing.T) {
	t.Setenv("PATH", privateTestDir(t))
	synctest.Test(t, func(t *testing.T) {
		const repo = "github.com/moltbunker/prover@"
		live := repo + strings.Repeat("a", 40)
		first, second := strings.Repeat("b", 40), strings.Repeat("c", 40)
		var checks atomic.Int32
		var mu sync.Mutex
		var builds []string
		var cancelled bool
		// Intercept every request before DNS or a socket. Only the exact
		// branch and the two public project files have synthetic responses.
		original, base := http.DefaultTransport, testGitHub
		t.Cleanup(func() { http.DefaultTransport, testGitHub = original, base })
		testGitHub = "https://scheduled.invalid"
		http.DefaultTransport = scheduledTransport(func(req *http.Request) (*http.Response, error) {
			branch := testGitHub + "/api/repos/moltbunker/prover/commits/main"
			if req.URL.String() == branch && checks.Add(1) == 4 {
				// Stop the daemon while the fourth lookup is in flight.
				<-req.Context().Done()
				cancelled = true
				return nil, req.Context().Err()
			}
			head := first
			if checks.Load() >= 3 {
				head = second
			}
			var body string
			switch req.URL.String() {
			case branch:
				body = head
			case testGitHub + "/raw/moltbunker/prover/" + head + "/bunker.json":
				body = `{"name":"shift","language":"c","source":"agent.c","test":{"route":"shift","input":"a","reply":"A"}}`
			case testGitHub + "/raw/moltbunker/prover/" + head + "/agent.c":
				body = "sample"
			default:
				t.Error("unexpected repository request")
				return nil, context.Canceled
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})
		f := newAgentFixture(t)
		id, release := followedDeployment(t, f, live)
		h := f.open(t)
		before, err := h.Follow(t.Context(), id, release, "main", "", false)
		if err != nil || before.State != v1.Agent_STATE_STOPPED || len(before.Activation) != 32 {
			t.Fatal("follow signed release", err)
		}
		h.Close()

		start := func() *agentHost {
			h := f.open(t)
			h.exe = filepath.Join(f.profile, "no-cli", "bunkerd")
			cfg := api.Config{Dir: f.profile, Agents: h, Builder: &macBuilder{}}
			installGitHub(&cfg)
			synctest.Wait()
			service := cfg.GitHub.(*repositoryService)
			service.busy.Lock()
			defer service.busy.Unlock()
			service.accept = func(raw []byte) (string, error) { p, err := parseProject(raw); return p.Source, err }
			service.build = func(_ context.Context, dir string) (*v1.ProjectBuildReply, error) {
				if _, err := readProject(dir); err != nil {
					return nil, err
				}
				mu.Lock()
				builds = append(builds, filepath.Base(dir))
				mu.Unlock()
				return &v1.ProjectBuildReply{Directory: filepath.Join(dir, ".bunker", "build-012345abcdef"), Name: "shift", Input: "a"}, nil
			}
			return h
		}
		advance := func(d time.Duration) { time.Sleep(d); synctest.Wait() }
		verify := func(h *agentHost, want ...string) {
			t.Helper()
			agents, _, _ := h.Snapshot()
			mu.Lock()
			defer mu.Unlock()
			if len(agents) != 1 || !slices.Equal(builds, want) {
				t.Fatalf("built %d times, wanted %d", len(builds), len(want))
			}
			a := agents[0]
			if !a.UpdateBuilt || a.Update != repo+want[len(want)-1] || a.Source != live || a.State != before.State ||
				!slices.Equal(a.Release, before.Release) || !slices.Equal(a.Activation, before.Activation) || a.ExpiresUnix != before.ExpiresUnix {
				t.Fatal("scheduler changed the owner decision or lost the update")
			}
		}
		h = start()
		advance(followFirst - time.Second)
		if checks.Load() != 0 {
			t.Fatal("looked before first scheduled check")
		}
		advance(time.Second)
		verify(h, first)
		advance(followEvery)
		if checks.Load() != 2 {
			t.Fatal("missed repeated check")
		}
		verify(h, first)
		advance(followEvery)
		verify(h, first, second)
		advance(followEvery)
		h.Close()
		if !cancelled || checks.Load() != 4 {
			t.Fatal("shutdown left a check in flight")
		}
		advance(followEvery)
		if checks.Load() != 4 {
			t.Fatal("checked after shutdown")
		}
		h = start()
		advance(followFirst)
		if checks.Load() != 5 {
			t.Fatal("startup missed persisted follow")
		}
		verify(h, first, second)
		if _, err := h.Follow(t.Context(), id, release, "", "", false); err != nil {
			t.Fatal(err)
		}
		advance(followEvery)
		if checks.Load() != 5 {
			t.Fatal("checked after opt-out")
		}
		h.Close()
	})
}
