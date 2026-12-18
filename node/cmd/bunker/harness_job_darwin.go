//go:build darwin && arm64 && cgo && builder_vm

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
	"unicode/utf8"

	"bunker.local/node/internal/darwinacl"
	"bunker.local/node/internal/harness"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"golang.org/x/sys/unix"
)

func privateHarnessDir(path string) bool {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return false
	}
	return darwinacl.RuntimeDir(path)
}

func (j *harnessJob) path(names ...string) string {
	return filepath.Join(j.adapter.root, j.ID, filepath.Join(names...))
}

func (j *harnessJob) save(phase string) error {
	j.Phase = phase
	raw, err := json.Marshal(j)
	if err != nil || !darwinacl.RuntimeDir(j.path()) {
		return errHarness
	}
	dir, err := os.Open(j.path())
	if err != nil {
		return errHarness
	}
	defer dir.Close()
	f, err := os.CreateTemp(j.path(), ".state-")
	if err != nil {
		return errHarness
	}
	defer os.Remove(f.Name())
	_, w := f.Write(raw)
	if errors.Join(w, f.Sync(), f.Close()) != nil || os.Rename(f.Name(), j.path("state.json")) != nil || dir.Sync() != nil {
		return errHarness
	}
	return nil
}

// Discover the kit on the same node that will run the build. Do not retry
// discovery for a recorded operation, which may outlive its original kit.
func (a *macHarness) recipes(ctx context.Context) ([]string, error) {
	if ctx.Err() != nil || a.start(ctx) != nil {
		return nil, errNodeOffline
	}
	host, err := a.control.diagnostics(ctx)
	if err != nil || !host.Agents || host.System != "darwin" {
		return nil, errNodeOffline
	}
	return host.Recipes, nil
}

func (a *macHarness) request(ctx context.Context, req harness.Request) (r harness.Result) {
	r = harness.Result{Version: 1, Operation: req.Operation, ID: req.ID, State: "denied", Phase: "input", Reason: "invalid_request"}
	if req.Operation == "capabilities" {
		r.Phase = "capabilities"
		recipes, err := a.recipes(ctx)
		if err != nil {
			r.Reason = "node_unavailable"
			return r
		}
		r.Languages = recipes
		r.State, r.Reason = "succeeded", ""
		r.Scope = "macOS public stateless single-file text, source/reply <=65536 bytes, input <=1024 bytes, native owner prompts, loopback 3+3, 900 seconds, zero spend"
		return r
	}
	if ctx.Err() != nil || !darwinacl.RuntimeDir(a.root) && (!privateHarnessDir(filepath.Dir(a.root)) || !privateHarnessDir(a.root)) {
		r.Reason = "unsafe_profile"
		return r
	}
	lock, err := os.Open(a.root)
	if err != nil {
		r.Reason = "profile_unavailable"
		return r
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		r.State, r.Phase, r.Reason = "uncertain", "lock", "busy"
		return r
	}

	j := harnessJob{adapter: a, ID: req.ID}
	canonical, _ := json.Marshal(req)
	requestPin := harnessHash(a.actor + "\n" + string(canonical))
	_, err = os.Lstat(j.path())
	if errors.Is(err, os.ErrNotExist) {
		if req.Operation != "build" {
			r.Reason = "unknown_operation"
			return r
		}
		recipes, err := a.recipes(ctx)
		if err != nil {
			r.Reason = "node_unavailable"
			return r
		}
		if !slices.Contains(recipes, req.Language) {
			r.Reason = "recipe_unavailable"
			return r
		}
		if ctx.Err() != nil || !a.consent(fmt.Sprintf("Approve two offline builds and a sandbox test for %s?\n\nPublic %s source • route %s • zero spend\nSource SHA-256\n%s\nTest input SHA-256\n%s\nExpected reply SHA-256\n%s\n\nNo deployment or signing is included.", a.actor, req.Language, req.Route, harnessHash(req.Source), harnessHash(req.Input), harnessHash(req.Expected))) || ctx.Err() != nil {
			r.Phase, r.Reason = "build", "approval_denied"
			return r
		}
		if os.Mkdir(j.path(), 0700) != nil {
			r.Reason = "profile_unavailable"
			return r
		}
		j.Version, j.Actor, j.RequestPin = 1, a.actor, requestPin
		j.Language, j.Route, j.Source, j.Input, j.Expected = req.Language, req.Route, harnessHash(req.Source), req.Input, req.Expected
		if j.save("building") != nil {
			r.Reason = "journal_unavailable"
			return r
		}
		err = j.compile(ctx, req.Source)
		if err != nil {
			r.State, r.Phase, r.Reason, r.Attempts = "failed", "build", "build_or_test_failed", 2
			if ctx.Err() != nil {
				r.State, r.Reason = "cancelled", "interrupted"
			}
			if j.save(r.State) != nil {
				r.State = "uncertain"
			}
			return r
		}
	} else {
		if err != nil || !darwinacl.RuntimeDir(j.path()) {
			r.Reason = "profile_unavailable"
			return r
		}
		data, e := readPrivateBuildFile(ctx, j.path("state.json"), 1<<20)
		if e != nil || json.Unmarshal(data, &j) != nil || j.ID != req.ID || j.Actor != a.actor || j.Version != 1 {
			r.Reason = "journal_unavailable"
			return r
		}
		if req.Operation == "build" && requestPin != j.RequestPin || req.Component != "" && req.Component != j.Component || req.Release != "" && req.Release != j.Plan.Release {
			r.Reason = "operation_conflict"
			return r
		}
		// Never start a third compiler VM. An interrupted writer may have
		// persisted both outputs before the final journal rename.
		if j.Phase == "building" {
			if j.inspect(ctx) != nil || !j.checkRecoveredTest(ctx) || j.save("built") != nil {
				r.State, r.Phase, r.Reason, r.Attempts = "uncertain", "build", "incomplete_build", 2
				return r
			}
		}
	}
	r.Attempts = 2
	r.Language, r.Source, r.Route = j.Language, j.Source, j.Route
	r.Component, r.Receipt = j.Component, j.Receipt
	r.Phase = j.Phase
	r.Reason = ""
	if j.Phase == "failed" || j.Phase == "cancelled" {
		r.State, r.Reason = j.Phase, "build_or_test_failed"
		return r
	}
	if j.Component == "" || j.Receipt == "" {
		r.Reason = "missing_evidence"
		return r
	}
	defer func() {
		r.Release, r.Expires = j.Plan.Release, j.Plan.Expires
		if r.Active != nil && *r.Active {
			r.Activation = j.Activation
		}
		if ctx.Err() != nil {
			r.State, r.Reason = "uncertain", "interrupted_check_status"
		}
	}()
	switch req.Operation {
	case "build":
		r.Phase, r.State = "built", "succeeded"
		r.Reply, r.ReplyHash = &j.Expected, harnessHash(j.Expected)
	case "test":
		r.Phase = "test"
		if !j.test(ctx, &r, req.Input) {
			r.State, r.Reason = "failed", "test_failed"
			return r
		}
		r.State = "succeeded"
	case "status":
		j.status(ctx, &r)
	case "deploy", "resume":
		if req.Operation == "resume" && j.Phase == "built" || j.Phase == "stopped" {
			r.Reason = "no_pending_deployment"
			return r
		}
		err = j.deploy(ctx, &r)
		if errors.Is(err, errDecision) {
			r.State, r.Reason = "pending_approval", "owner_decision_required"
		} else if err != nil && r.Reason == "" {
			r.State, r.Reason = "uncertain", "check_status_before_resume"
		}
	case "query":
		if err = j.query(ctx, &r, req.Input, false); err != nil {
			r.State, r.Reason = "failed", "unavailable"
		}
	case "stop":
		j.stop(ctx, &r)
	}
	return r
}

func (j *harnessJob) test(ctx context.Context, r *harness.Result, input string) bool {
	if j.adapter.start(ctx) != nil {
		return false
	}
	out, err := j.adapter.control.testBuild(ctx, &pb.TestBuildRequest{
		Component: j.path("build", "agent.wasm"), ComponentSha256: mustPinBytes(j.Component), Route: j.Route, Input: []byte(input),
	})
	return err == nil && setHarnessReply(r, append([]byte{}, out.Reply...))
}

func (j *harnessJob) checkRecoveredTest(ctx context.Context) bool {
	var r harness.Result
	return j.test(ctx, &r, j.Input) && *r.Reply == j.Expected
}

func setHarnessReply(r *harness.Result, data []byte) bool {
	if data == nil || len(data) > 65536 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	reply := string(data)
	r.Reply, r.ReplyHash = &reply, harnessHash(reply)
	r.Observed = time.Now().Unix()
	return true
}

func (j *harnessJob) compile(ctx context.Context, source string) error {
	if j.adapter.start(ctx) != nil {
		return errHarness
	}
	out, err := j.adapter.control.buildAgent(ctx, &pb.BuildAgentRequest{
		Directory: j.path("build"), Language: j.Language, Route: j.Route, Source: []byte(source),
		Input: []byte(j.Input), SourceSha256: mustPinBytes(j.Source), ExpectedSha256: mustPinBytes(harnessHash(j.Expected)), SaveSource: true,
	})
	if err != nil || string(out.Reply) != j.Expected {
		return errHarness
	}
	j.Receipt = harnessHash(string(out.Receipt))
	if j.inspect(ctx) != nil {
		return errHarness
	}
	return j.save("built")
}

func (j *harnessJob) inspect(ctx context.Context) error {
	if j.adapter.start(ctx) != nil {
		return errHarness
	}
	review, err := j.adapter.control.inspectBuild(ctx, j.path("build"))
	if err != nil {
		return errHarness
	}
	out, err := wasmapp.ParseReceipt(review.Receipt)
	digest := harnessHash(string(review.Receipt))
	if err != nil || profileLanguage(out.Profile) != j.Language || out.Route != j.Route || out.Source != j.Source ||
		out.Input != harnessHash(j.Input) || out.Expected != harnessHash(j.Expected) ||
		j.Component != "" && out.Component != j.Component || j.Receipt != "" && digest != j.Receipt {
		return errHarness
	}
	j.Component, j.Receipt = out.Component, digest
	return nil
}
