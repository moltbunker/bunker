package workload

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
)

var workflowTarget = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

// Valid checks the closed wire profile. The recipient must independently
// authenticate the signing key and verify the binding, grant, time and ID.
func (q WorkflowCall) Valid() bool {
	manual := q.Version == 1 && q.NotBefore == 0
	scheduled := q.Version == 2 && q.NotBefore > 0 && q.NotBefore < q.Expires
	if q.Domain != "bunker/workflow-call" || (!manual && !scheduled) || !records.ValidNetwork(q.Network) ||
		q.Owner == q.Audience || !records.ValidIssuer(q.Owner[:]) || !records.ValidIssuer(q.Audience[:]) ||
		q.Head == (policy.Digest{}) || q.Operation == (policy.Digest{}) ||
		q.Destination == (policy.Digest{}) || q.Grant == (policy.Digest{}) || q.Expires <= 0 ||
		q.AmountMicrounits != 0 || q.ReplyBytes == 0 || q.ReplyBytes > 16384 ||
		q.WallMS == 0 || q.WallMS > 5000 || !workflowTarget.MatchString(q.Target) {
		return false
	}
	switch q.Binding {
	case "repository-read":
		return q.Input == "HEAD"
	case "model-complete", "email-send":
		if len(q.Input) == 0 || len(q.Input) > 16384 || !utf8.ValidString(q.Input) ||
			strings.TrimSpace(q.Input) == "" || strings.Contains(q.Input, "://") {
			return false
		}
		for _, r := range q.Input {
			if (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.Is(unicode.Cf, r) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// ProposeWorkflow signs one named request. It cannot grant dispatch or
// substitute for a separate owner's approval when the binding requires one.
func (a *Agent) ProposeWorkflow(q WorkflowCall) ([]byte, error) {
	if a == nil || a.state == nil {
		return nil, ErrLocked
	}
	s := a.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signing == nil {
		return nil, ErrLocked
	}
	if q.Network != s.record.Network || q.Owner == s.record.Issuer || q.Audience == s.record.Issuer || !q.Valid() {
		return nil, ErrScope
	}
	payload, err := records.Canonical(q)
	if err != nil {
		return nil, err
	}
	defer clear(payload)
	return records.Seal(s.signing, payload)
}
