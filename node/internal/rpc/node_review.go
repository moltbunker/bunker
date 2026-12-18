package rpc

import (
	"math"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

const (
	maxReviewReleases = 16
	maxReviewGrants   = 3
)

// CheckNodeReview bounds only a diagnostic projection. Its contents cannot
// establish launch eligibility, authenticate a release or authorize a call.
func CheckNodeReview(s *v1.NodeReview) error {
	if s == nil || len(s.Releases) > maxReviewReleases || len(s.Grants) > maxReviewGrants ||
		CheckKnown(s) != nil || len(s.Profile) > 64 || !identifier.MatchString(s.Profile) || s.Generation == 0 ||
		(!s.NetworkEnabled && (s.Connections != 0 || s.Rejected != 0 || s.Failed != 0)) ||
		(!s.PaperEnabled && (s.Strikes != 0 || s.Quarantined != 0)) || uint64(s.Strikes)+uint64(s.Quarantined) > 256 ||
		(s.Agents == 0) != (len(s.Releases) == 0) {
		return ErrControl
	}
	type agentKey struct {
		network string
		id      [32]byte
	}
	agents := make(map[agentKey]bool)
	for _, event := range s.Releases {
		if event == nil || len(event.Network) > 63 || !identifier.MatchString(event.Network) ||
			!validCommitment(event.Agent) || !validCommitment(event.Digest) ||
			event.Generation == 0 || event.Generation > math.MaxInt64 {
			return ErrControl
		}
		switch event.Kind {
		case "approved", "activated", "revoked", "imported":
		default:
			return ErrControl
		}
		agents[agentKey{event.Network, [32]byte(event.Agent)}] = true
	}
	if uint32(len(agents)) > s.Agents {
		return ErrControl
	}
	entries := uint64(s.Pending) + uint64(s.Queued) + uint64(s.Uncertain) + uint64(s.Completed)
	if entries > 256 {
		return ErrControl
	}
	seen := make(map[string]bool)
	var current, currentEmail bool
	for _, g := range s.Grants {
		if g == nil || seen[g.Binding] || g.Expires == 0 || g.Expires > math.MaxInt64 {
			return ErrControl
		}
		switch g.Binding {
		case "model-complete", "email-send", "repository-read":
		default:
			return ErrControl
		}
		switch g.State {
		case "current":
			current = true
			currentEmail = currentEmail || g.Binding == "email-send"
		case "future", "expired":
		default:
			return ErrControl
		}
		seen[g.Binding] = true
	}
	// Review counts exclude expired calls. Only email requires approval.
	if (entries != 0 && !current) || (s.Pending != 0 && !currentEmail) {
		return ErrControl
	}
	return nil
}
