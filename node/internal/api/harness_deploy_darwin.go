//go:build darwin && arm64 && cgo && builder_vm

package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"bunker.local/node/internal/harness"
	"bunker.local/node/internal/identity"
	pb "bunker.local/node/internal/rpc/controlv1"
)

func (j *harnessJob) ownerVault() string {
	return filepath.Join(j.adapter.root, "owner", "owner.vault")
}

func (j *harnessJob) prepareOwner(ctx context.Context) error {
	path := j.ownerVault()
	c := j.adapter.control
	action := pb.OpenOwnerRequest_ACTION_OPEN
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		action = pb.OpenOwnerRequest_ACTION_CREATE
	}
	owner, err := harnessAction(ctx, c, pb.Control_OpenOwner_FullMethodName, &pb.OpenOwnerRequest{Header: j.header(), Action: action, Selection: path}, c.OpenOwner)
	if err != nil {
		return err
	}
	j.Owner = hex.EncodeToString(owner.Owner)
	_, j.TrialMemory = TrialDeploymentTerms()
	return j.save("placement")
}

// Resume against the exact release and owner recorded before the independent
// decision. Never store new signatures in the coding agent's journal.
func (j *harnessJob) decide(ctx context.Context, activation bool) error {
	c := j.adapter.control
	owner, err := harnessAction(ctx, c, pb.Control_OpenOwner_FullMethodName, &pb.OpenOwnerRequest{Header: j.header(), Action: pb.OpenOwnerRequest_ACTION_OPEN, Selection: j.ownerVault()}, c.OpenOwner)
	if err != nil {
		return err
	}
	if hex.EncodeToString(owner.Owner) != j.Owner {
		return errHarness
	}
	q := &pb.OwnerAgentRequest{Header: j.header(), Agent: harnessPin(j.Agent), Release: harnessPin(j.Plan.Release), Owner: owner.Owner, Decision: harnessPin(j.Component)}
	method, call := pb.Control_ApproveAgentRelease_FullMethodName, c.ApproveAgentRelease
	if activation {
		q.Decision = harnessPin(j.Activation)
		method, call = pb.Control_ApproveAgentActivation_FullMethodName, c.ApproveAgentActivation
	}
	out, err := harnessAction(ctx, c, method, q, call)
	if err != nil {
		return err
	}
	if !j.matchesFleet(out.Agent) || out.Agent.State == pb.Agent_STATE_PREPARED || activation && !bytes.Equal(q.Decision, out.Agent.Activation) {
		return errHarness
	}
	return nil
}

// The operation ID and the original request bytes make a placement
// repeatable after a lost reply. Legacy placements used an implicit 512 MiB.
func (j *harnessJob) plan(ctx context.Context) error {
	c := j.adapter.control
	seconds, memory := TrialDeploymentTerms()
	if seconds != 900 || memory != 512<<20 || j.TrialMemory != 0 && j.TrialMemory != memory {
		return errHarness
	}
	q := &pb.PrepareAgentRequest{Header: j.header(), Name: j.Route, BuildDir: j.path("build"), Input: []byte(j.Input),
		Component: harnessPin(j.Component), Receipt: harnessPin(j.Receipt), Owner: harnessPin(j.Owner), Seconds: seconds, MemoryBytes: j.TrialMemory}
	q.Header.RequestId = "harness-" + j.Actor + "-" + j.ID
	draft, err := harnessAction(ctx, c, pb.Control_PrepareAgent_FullMethodName, q, c.PrepareAgent)
	if err != nil {
		return errHarness
	}
	a := draft.Agent
	now := uint64(time.Now().Unix())
	if !slices.Equal(a.Routes, []string{j.Route}) || a.ExpiresUnix <= now || a.ExpiresUnix > now+uint64(seconds) {
		return errHarness
	}
	j.Agent = hex.EncodeToString(a.Id)
	j.Plan = harnessPlan{Release: hex.EncodeToString(a.Release), Payload: hex.EncodeToString(draft.ReleasePayload),
		Component: j.Component, Receipt: j.Receipt, Agent: j.Agent, Routes: a.Routes, Generation: 1, Expires: int64(a.ExpiresUnix)}
	return j.save("release_approval")
}

// A snapshot can resolve a lost decision only for the exact planned agent.
// Never report the journal's activation for a different live activation.
func (j *harnessJob) matchesFleet(a *pb.Agent) bool {
	return a != nil && j.Plan.Generation == 1 && j.Agent == j.Plan.Agent && j.Component == j.Plan.Component && j.Receipt == j.Plan.Receipt &&
		hex.EncodeToString(a.Id) == j.Agent && hex.EncodeToString(a.Release) == j.Plan.Release &&
		hex.EncodeToString(a.Owner) == j.Owner && hex.EncodeToString(a.Component) == j.Component &&
		int64(a.ExpiresUnix) == j.Plan.Expires && slices.Equal(a.Routes, []string{j.Route}) && slices.Equal(a.Routes, j.Plan.Routes) &&
		(len(a.Activation) == 0 || hex.EncodeToString(a.Activation) == j.Activation)
}

func (j *harnessJob) fleet(ctx context.Context, r *harness.Result, action string) (*pb.Agent, error) {
	id, release := harnessPin(j.Agent), harnessPin(j.Plan.Release)
	if id == nil || release == nil {
		return nil, errHarness
	}
	c := j.adapter.control
	list, err := harnessAction(ctx, c, pb.Control_ListAgents_FullMethodName, &pb.StatusRequest{Header: j.header()}, c.ListAgents)
	if err != nil {
		return nil, err
	}
	var a *pb.Agent
	for _, candidate := range list.Agents {
		if bytes.Equal(candidate.Id, id) {
			a = candidate
			break
		}
	}
	if !j.matchesFleet(a) {
		return nil, errHarness
	}
	var out *pb.AgentReply
	switch action {
	case "status":
	case "enroll", "activate":
		encoded, method, call := j.Signed, pb.Control_EnrollAgent_FullMethodName, c.EnrollAgent
		if action == "activate" {
			encoded, method, call = j.ActivationApproval, pb.Control_ActivateAgent_FullMethodName, c.ActivateAgent
		}
		signed, e := identity.DecodeApproval([]byte(encoded))
		if e != nil {
			return nil, errHarness
		}
		out, err = harnessAction(ctx, c, method, &pb.SignedAgentRequest{Header: j.header(), Agent: id, Release: release, Approval: signed}, call)
	case "stop":
		out, err = harnessAction(ctx, c, pb.Control_ChangeAgent_FullMethodName, &pb.ChangeAgentRequest{Header: j.header(), Agent: id, Release: release, Change: pb.ChangeAgentRequest_CHANGE_STOP}, c.ChangeAgent)
	default:
		return nil, errHarness
	}
	if out != nil {
		a = out.Agent
	}
	if err != nil || !j.matchesFleet(a) {
		return nil, errHarness
	}
	serving, active, running := 0, len(a.Activation) != 0, agentRunning(a)
	for _, clone := range a.Clones {
		if clone.State == pb.Clone_STATE_SERVING {
			serving++
		}
	}
	r.Active, r.Running, r.Serving, r.Observed = &active, &running, &serving, time.Now().Unix()
	return a, nil
}

func agentRunning(a *pb.Agent) bool {
	switch a.State {
	case pb.Agent_STATE_STARTING, pb.Agent_STATE_READY, pb.Agent_STATE_SERVING, pb.Agent_STATE_DEGRADED:
		return true
	}
	return false
}

// A decision may already have committed before the client saved its new
// phase. An independent stop always wins, even when resuming an old journal.
func (j *harnessJob) resumePhase(a *pb.Agent) (string, error) {
	if !j.matchesFleet(a) || time.Now().Unix() >= j.Plan.Expires {
		return "", errHarness
	}
	switch j.Phase {
	case "release_approval", "enroll":
		if j.Activation != "" {
			return "", errHarness
		}
		if a.State == pb.Agent_STATE_PREPARED {
			return j.Phase, nil
		}
		if agentRunning(a) {
			return "stage", nil
		}
	case "activation_approval", "activate":
		if !agentRunning(a) || harnessPin(j.Activation) == nil {
			return "", errHarness
		}
		if len(a.Activation) != 0 {
			return "verify", nil
		}
		return j.Phase, nil
	}
	return "", errHarness
}

func (j *harnessJob) wait(ctx context.Context, r *harness.Result, activated bool) error {
	wait, cancel := context.WithTimeout(ctx, 42*time.Second)
	defer cancel()
	for {
		view, err := j.fleet(wait, r, "status")
		if err != nil || !*r.Running || time.Now().Unix() >= j.Plan.Expires {
			return errHarness
		}
		if activated && view.State == pb.Agent_STATE_SERVING || !activated && (view.State == pb.Agent_STATE_READY || *r.Active) {
			return nil
		}
		select {
		case <-wait.Done():
			return errHarness
		case <-time.After(750 * time.Millisecond):
		}
	}
}

func (j *harnessJob) activation(ctx context.Context, r *harness.Result) error {
	if err := j.wait(ctx, r, false); err != nil {
		return err
	}
	// A previously requested activation can finish while readiness is polled.
	if *r.Active {
		return j.save("verify")
	}
	c := j.adapter.control
	proof, err := harnessAction(ctx, c, pb.Control_ProveAgent_FullMethodName, &pb.AgentRequest{Header: j.header(), Agent: harnessPin(j.Agent), Release: harnessPin(j.Plan.Release)}, c.ProveAgent)
	if err != nil {
		return errHarness
	}
	activation := hex.EncodeToString(proof.Activation)
	// Never persist stale readiness proofs. Resume obtains three fresh
	// proofs and asks the authority to recheck the identical activation.
	if j.Activation != "" && j.Activation != activation {
		return errHarness
	}
	j.Activation = activation
	if j.save("activation_approval") != nil {
		return errHarness
	}
	r.Phase = j.Phase
	if err := j.decide(ctx, true); err != nil {
		return err
	}
	return j.save("verify")
}

func (j *harnessJob) deploy(ctx context.Context, r *harness.Result) error {
	if j.inspect(ctx) != nil {
		return errHarness
	}
	if j.Plan.Expires != 0 && j.Plan.Expires <= time.Now().Unix() {
		r.State, r.Reason = "failed", "expired"
		return errHarness
	}
	if j.Phase == "built" {
		if !j.adapter.consent(ctx, fmt.Sprintf("Prepare a public deployment for %s on this Mac?\n\n%s • %s • 15 minutes • zero spend • no effects\nThree local providers and three spares will run after release signing. Requests stay blocked until you sign activation. The fleet continues after the client exits.\n\nComponent SHA-256\n%s\nReceipt SHA-256\n%s", j.Actor, j.Language, j.Route, j.Component, j.Receipt)) || ctx.Err() != nil {
			r.State, r.Reason = "denied", "approval_denied"
			return errHarness
		}
		if j.save("owner") != nil {
			return errHarness
		}
	}
	if j.Phase == "owner" {
		r.Phase = j.Phase
		if err := j.prepareOwner(ctx); err != nil {
			return err
		}
	}
	if j.Phase == "placement" {
		r.Phase = j.Phase
		if err := j.plan(ctx); err != nil {
			return err
		}
	}
	switch j.Phase {
	case "release_approval", "enroll", "activation_approval", "activate":
		view, err := j.fleet(ctx, r, "status")
		if err != nil {
			return err
		}
		phase, err := j.resumePhase(view)
		if err != nil || phase != j.Phase && j.save(phase) != nil {
			return errHarness
		}
	}
	if j.Phase == "release_approval" {
		r.Phase = j.Phase
		if err := j.decide(ctx, false); err != nil {
			return err
		}
		if j.save("stage") != nil {
			return errHarness
		}
	}
	// Older journals can contain an already signed operation.
	if j.Phase == "enroll" {
		r.Phase = j.Phase
		if _, err := j.fleet(ctx, r, "enroll"); err != nil || j.save("stage") != nil {
			return errHarness
		}
	}
	r.Phase = j.Phase
	if j.Phase == "stage" || j.Phase == "activation_approval" {
		if err := j.activation(ctx, r); err != nil {
			return err
		}
	}
	if j.Phase == "activate" {
		r.Phase = j.Phase
		if _, err := j.fleet(ctx, r, "activate"); err != nil || j.save("verify") != nil {
			return errHarness
		}
	}
	if j.Phase != "verify" && j.Phase != "serving" {
		return errHarness
	}
	r.Phase = "verify"
	if j.wait(ctx, r, true) != nil || j.query(ctx, r, j.Input, true) != nil {
		r.State, r.Reason = "uncertain", "activated_but_unverified"
		return errHarness
	}
	if j.Phase == "verify" && j.save("serving") != nil {
		return errHarness
	}
	r.Phase, r.State = "serving", "succeeded"
	return nil
}

func (j *harnessJob) query(ctx context.Context, r *harness.Result, input string, verify bool) error {
	if harnessPin(j.Activation) == nil || j.Phase == "stopped" || time.Now().Unix() >= j.Plan.Expires {
		return errHarness
	}
	c := j.adapter.control
	answer, err := harnessAction(ctx, c, pb.Control_QueryAgent_FullMethodName, &pb.QueryAgentRequest{Header: j.header(), Agent: harnessPin(j.Agent), Release: harnessPin(j.Plan.Release), Route: j.Route, Input: []byte(input)}, c.QueryAgent)
	if err != nil || hex.EncodeToString(answer.Activation) != j.Activation || verify && string(answer.Reply) != j.Expected || !setHarnessReply(r, answer.Reply) {
		return errHarness
	}
	r.State, r.Activation, r.Provider = "succeeded", j.Activation, hex.EncodeToString(answer.Provider)
	return nil
}

func (j *harnessJob) status(ctx context.Context, r *harness.Result) {
	if j.Plan.Expires != 0 && time.Now().Unix() >= j.Plan.Expires {
		r.State, r.Reason = "failed", "expired"
		return
	}
	switch j.Phase {
	case "built", "stopped":
		r.State = "succeeded"
		return
	case "owner":
		r.State = "pending_approval"
		return
	case "placement", "enroll":
		r.State, r.Reason = "uncertain", "resume_required"
		return
	}
	view, err := j.fleet(ctx, r, "status")
	if err != nil {
		r.State, r.Reason = "uncertain", "unavailable"
		return
	}
	switch j.Phase {
	case "release_approval", "activation_approval":
		if phase, err := j.resumePhase(view); err == nil && phase == j.Phase {
			r.State = "pending_approval"
		} else {
			r.State, r.Reason = "uncertain", "resume_required"
		}
	case "serving":
		if *r.Active && *r.Running && *r.Serving == 3 {
			r.State = "succeeded"
		} else {
			r.State, r.Reason = "uncertain", "degraded"
		}
	default:
		r.State, r.Reason = "uncertain", "resume_required"
	}
}

func (j *harnessJob) stop(ctx context.Context, r *harness.Result) {
	if j.Phase == "stopped" {
		r.State = "succeeded"
		return
	}
	if _, err := j.fleet(ctx, r, "status"); err != nil {
		r.State, r.Reason = "uncertain", "unavailable"
		return
	}
	if *r.Running {
		if !j.adapter.consent(ctx, strings.Join([]string{"Stop all three local replicas and recovery for " + j.Actor + "?", j.Plan.Release}, "\n\n")) || ctx.Err() != nil {
			r.State, r.Reason = "denied", "approval_denied"
			return
		}
		if j.save("stopping") != nil {
			r.State, r.Reason = "uncertain", "journal_unavailable"
			return
		}
		if _, err := j.fleet(ctx, r, "stop"); err != nil {
			r.State, r.Reason = "uncertain", "check_status"
			return
		}
	}
	if j.save("stopped") != nil {
		r.State, r.Reason = "uncertain", "journal_unavailable"
		return
	}
	r.Phase, r.State = "stopped", "succeeded"
}
