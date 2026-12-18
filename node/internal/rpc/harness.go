package rpc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"bunker.local/node/internal/harness"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

const HarnessScope = "macOS public stateless single-file text, source/reply <=65536 bytes, input <=1024 bytes, native owner prompts, loopback 3+3, 900 seconds, zero spend"

var harnessID = regexp.MustCompile("^[0-9a-f]{16,32}$")

func CheckHarnessRequest(q *v1.HarnessRequest) error {
	_, err := HarnessInput(q)
	return err
}

// Use the very same closed field sets and byte limits as the CLI and the
// advertised MCP tools. Optional strings preserve required empty inputs.
func HarnessInput(q *v1.HarnessRequest) (harness.Request, error) {
	if q == nil || !validControlProof(q.Header) || len(q.Source) > 65536 || len(q.GetExpected()) > 65536 ||
		len(q.GetInput()) > maxAgentProbe || !optionalCommitment(q.Component) || !optionalCommitment(q.Release) {
		return harness.Request{}, ErrControl
	}
	fields := map[string]string{
		"operation_id": q.OperationId, "source": q.Source, "route": q.Route, "language": q.Language,
		"component_sha256": hex.EncodeToString(q.Component), "release_sha256": hex.EncodeToString(q.Release),
	}
	for k, v := range fields {
		if v == "" {
			delete(fields, k)
		}
	}
	if q.Input != nil {
		fields["input"] = *q.Input
	}
	if q.Expected != nil {
		fields["expected"] = *q.Expected
	}
	raw, err := json.Marshal(fields)
	r, ok := harness.Parse(raw, "bunker_"+q.Operation)
	if err != nil || !ok {
		return harness.Request{}, ErrControl
	}
	return r, nil
}

func CheckHarnessReply(r *v1.HarnessReply) error {
	if r == nil || len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) ||
		!optionalCommitment(r.Component) || !optionalCommitment(r.Receipt) || !optionalCommitment(r.Source) ||
		!optionalCommitment(r.Release) || !optionalCommitment(r.Activation) || !optionalCommitment(r.Provider) ||
		r.Expires < 0 || r.Expires > maxAgentExpiryUnix || r.Observed < 0 || r.Observed > maxAgentExpiryUnix ||
		r.Attempts != 0 && r.Attempts != 2 || r.Language != "" && !slices.Contains(harness.Languages(), r.Language) ||
		r.Route != "" && !agentRoute.MatchString(r.Route) || r.GetServing() > agentCloneCount ||
		(r.Active == nil) != (r.Serving == nil) || (r.Running == nil) != (r.Serving == nil) {
		return ErrControl
	}
	switch r.State {
	case "denied", "uncertain", "succeeded", "failed", "pending_approval", "cancelled":
	default:
		return ErrControl
	}
	switch r.Phase {
	case "input", "capabilities", "lock", "build", "built", "test", "failed", "cancelled", "owner", "placement", "release_approval", "enroll", "stage", "activation_approval", "activate", "verify", "serving", "stopping", "stopped":
	default:
		return ErrControl
	}
	switch r.Reason {
	case "", "invalid_request", "node_unavailable", "unsafe_profile", "profile_unavailable", "busy", "unknown_operation", "recipe_unavailable", "approval_denied", "journal_unavailable", "build_or_test_failed", "interrupted", "operation_conflict", "incomplete_build", "missing_evidence", "interrupted_check_status", "test_failed", "no_pending_deployment", "owner_decision_required", "check_status_before_resume", "unavailable", "expired", "activated_but_unverified", "resume_required", "degraded", "check_status":
	default:
		return ErrControl
	}
	if r.Operation == "capabilities" {
		if r.OperationId != "" || r.Phase != "capabilities" || len(r.Languages) > len(harness.Languages()) ||
			r.State == "succeeded" && r.Scope != HarnessScope || r.State != "succeeded" && (r.Scope != "" || len(r.Languages) != 0) {
			return ErrControl
		}
		for i, language := range r.Languages {
			if !slices.Contains(harness.Languages(), language) || slices.Contains(r.Languages[:i], language) {
				return ErrControl
			}
		}
	} else if !harnessID.MatchString(r.OperationId) || r.Phase == "capabilities" || r.Scope != "" || len(r.Languages) != 0 ||
		!slices.Contains([]string{"build", "test", "deploy", "resume", "query", "stop", "status"}, r.Operation) {
		return ErrControl
	}
	if r.Reply != nil {
		text := *r.Reply
		if len(text) > 65536 || !utf8.ValidString(text) || strings.ContainsRune(text, 0) ||
			!slices.Contains([]string{"build", "test", "deploy", "resume", "query"}, r.Operation) {
			return ErrControl
		}
		pin := sha256.Sum256([]byte(text))
		if !bytes.Equal(pin[:], r.ReplyHash) {
			return ErrControl
		}
	} else if len(r.ReplyHash) != 0 {
		return ErrControl
	}
	return nil
}
