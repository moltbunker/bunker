package rpc

import (
	"bytes"
	"crypto/sha256"
	"path/filepath"
	"unicode/utf8"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"google.golang.org/protobuf/proto"
)

func checkAuthoringRequest(req ControlRequest) error {
	if !validControlProof(req.GetHeader()) {
		return ErrControl
	}
	switch q := req.(type) {
	case *v1.OpenOwnerRequest:
		if q.Action == v1.OpenOwnerRequest_ACTION_SETUP {
			if q.Selection == "" {
				return nil
			}
			if filepath.Base(filepath.Dir(q.Selection)) != ".bunker-owner" {
				return ErrControl
			}
		} else if q.Action != v1.OpenOwnerRequest_ACTION_CREATE && q.Action != v1.OpenOwnerRequest_ACTION_OPEN {
			return ErrControl
		}
		if !selectedPath(q.Selection) || filepath.Base(q.Selection) != "owner.vault" {
			return ErrControl
		}
	case *v1.OwnerAgentRequest:
		if !validCommitment(q.Agent) || !validCommitment(q.Release) || !validCommitment(q.Owner) || !validCommitment(q.Decision) {
			return ErrControl
		}
	case *v1.BuildAgentRequest:
		switch q.Language {
		case "c", "rust", "typescript", "javascript", "go", "python":
		default:
			return ErrControl
		}
		sum := sha256.Sum256(q.Source)
		if !selectedPath(q.Directory) || !agentRoute.MatchString(q.Route) || len(q.Source) == 0 || len(q.Source) > 64<<10 ||
			!utf8.Valid(q.Source) || bytes.IndexByte(q.Source, 0) >= 0 || len(q.Input) > maxAgentInput || q.SaveSource && len(q.Input) > maxAgentProbe ||
			!bytes.Equal(q.SourceSha256, sum[:]) || !validCommitment(q.ExpectedSha256) {
			return ErrControl
		}
	case *v1.InspectBuildRequest:
		if !selectedPath(q.Directory) {
			return ErrControl
		}
	case *v1.TestBuildRequest:
		if !selectedPath(q.Component) || !validCommitment(q.ComponentSha256) || len(q.Input) > maxAgentInput ||
			!agentRoute.MatchString(q.Route) || (q.ProposalDirectory != "" && !selectedPath(q.ProposalDirectory)) {
			return ErrControl
		}
	default:
		return ErrControl
	}
	return nil
}

func checkAuthoringReply(reply proto.Message) error {
	r, ok := reply.(interface{ GetRequestId() string })
	if !ok || len(r.GetRequestId()) > 128 || !identifier.MatchString(r.GetRequestId()) {
		return ErrControl
	}
	switch v := reply.(type) {
	case *v1.OwnerReply:
		if !validCommitment(v.Owner) {
			return ErrControl
		}
	case *v1.BuildReview:
		if v.ComponentBytes == 0 || v.ComponentBytes > 64<<20 || len(v.Receipt) == 0 || len(v.Receipt) > 4096 {
			return ErrControl
		}
	case *v1.BuildAgentReply:
		if len(v.Receipt) == 0 || len(v.Receipt) > 4096 || len(v.Reply) > maxAgentReply {
			return ErrControl
		}
	case *v1.TestBuildReply:
		if !validCommitment(v.ComponentSha256) || len(v.Reply) > maxAgentReply {
			return ErrControl
		}
	default:
		return ErrControl
	}
	return nil
}

func CheckProjectBuildReply(r *v1.ProjectBuildReply) error {
	if r == nil || !selectedPath(r.Directory) || len(r.Input) > maxAgentProbe || r.Name != "" && !ValidAgentName(r.Name) {
		return ErrControl
	}
	return nil
}
