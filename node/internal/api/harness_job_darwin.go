//go:build darwin && arm64 && cgo && builder_vm

package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
	"unicode/utf8"

	"bunker.local/node/internal/authoring"
	"bunker.local/node/internal/darwinacl"
	"bunker.local/node/internal/harness"
	"bunker.local/node/internal/rpc"
	pb "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/wasmapp"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var errHarness = errors.New("local agent operation unavailable")
var errDecision = errors.New("owner decision required")

func harnessHash(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }

func harnessPin(s string) []byte {
	d, ok := wasmapp.Digest(s)
	if !ok {
		return nil
	}
	return d[:]
}

func (c *control) runHarness(ctx context.Context, actor string, req harness.Request) harness.Result {
	a := macHarness{actor: actor, root: filepath.Join(c.cfg.Harness.Root, actor), control: c, consent: c.cfg.Harness.Consent}
	return a.request(ctx, req)
}

func (j *harnessJob) header() *pb.Header {
	return &pb.Header{Major: rpc.Major, Profile: j.adapter.control.auth.profile, RequestId: rand.Text()}
}

// Internal steps keep their individual limits, typed checks and response
// bindings. Only this workflow selects the method and constructs its inputs.
func harnessAction[Q rpc.ControlRequest, R any](ctx context.Context, c *control, method string, q Q, call func(context.Context, Q) (R, error)) (R, error) {
	var zero R
	if ctx.Err() != nil || rpc.CheckRequest(q) != nil || q.GetHeader().Profile != c.auth.profile {
		return zero, errHarness
	}
	step, cancel := context.WithTimeout(ctx, unaryTimeout(method, challengeTTL))
	defer cancel()
	r, err := call(step, q)
	if err != nil {
		if status.Code(err) == codes.Canceled && ctx.Err() == nil {
			return zero, errDecision
		}
		return zero, err
	}
	if step.Err() != nil {
		return zero, step.Err()
	}
	switch any(r).(type) {
	case *pb.PreparedAgent, *pb.AgentReply, *pb.AgentProof, *pb.AgentAnswer, *pb.AgentList:
		if checkAgentCall(c.auth.profile, c.auth.generation, q, r) != nil {
			return zero, errHarness
		}
	}
	return r, nil
}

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
	if ctx.Err() != nil || a.control.cfg.Diagnostics == nil || a.control.cfg.Agents == nil {
		return nil, errHarness
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	host, err := a.control.cfg.Diagnostics(ctx)
	if err != nil || host == nil || ctx.Err() != nil {
		return nil, errHarness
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
		r.Scope = rpc.HarnessScope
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
		if ctx.Err() != nil || !a.consent(ctx, fmt.Sprintf("Approve two offline builds and a sandbox test for %s?\n\nPublic %s source • route %s • zero spend\nSource SHA-256\n%s\nTest input SHA-256\n%s\nExpected reply SHA-256\n%s\n\nNo deployment or signing is included.", a.actor, req.Language, req.Route, harnessHash(req.Source), harnessHash(req.Input), harnessHash(req.Expected))) || ctx.Err() != nil {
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
		data, e := authoring.ReadPrivateFile(ctx, j.path("state.json"), 1<<20)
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
	c := j.adapter.control
	out, err := harnessAction(ctx, c, pb.Control_TestBuild_FullMethodName, &pb.TestBuildRequest{Header: j.header(),
		Component: j.path("build", "agent.wasm"), ComponentSha256: harnessPin(j.Component), Route: j.Route, Input: []byte(input),
	}, c.TestBuild)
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
	c := j.adapter.control
	out, err := harnessAction(ctx, c, pb.Control_BuildAgent_FullMethodName, &pb.BuildAgentRequest{Header: j.header(),
		Directory: j.path("build"), Language: j.Language, Route: j.Route, Source: []byte(source),
		Input: []byte(j.Input), SourceSha256: harnessPin(j.Source), ExpectedSha256: harnessPin(harnessHash(j.Expected)), SaveSource: true,
	}, c.BuildAgent)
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
	c := j.adapter.control
	review, err := harnessAction(ctx, c, pb.Control_InspectBuild_FullMethodName, &pb.InspectBuildRequest{Header: j.header(), Directory: j.path("build")}, c.InspectBuild)
	if err != nil {
		return errHarness
	}
	out, err := wasmapp.ParseReceipt(review.Receipt)
	digest := harnessHash(string(review.Receipt))
	if err != nil || authoring.Language(out.Profile) != j.Language || out.Route != j.Route || out.Source != j.Source ||
		out.Input != harnessHash(j.Input) || out.Expected != harnessHash(j.Expected) ||
		j.Component != "" && out.Component != j.Component || j.Receipt != "" && digest != j.Receipt {
		return errHarness
	}
	j.Component, j.Receipt = out.Component, digest
	return nil
}
