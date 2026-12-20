package rpc

import (
	"bytes"
	"crypto/sha256"
	"math"
	"path/filepath"
	"regexp"
	"strings"

	v1 "bunker.local/node/internal/rpc/controlv1"
	"bunker.local/node/internal/site"
)

const (
	MaxAgents          = 64
	MaxAgentEvents     = 512
	maxAgentApproval   = 8192 + 128
	maxAgentEvidence   = 12288
	maxAgentInput      = 256 << 10
	maxAgentProbe      = 1024
	maxAgentReply      = 256 << 10
	maxAgentRoutes     = 8
	maxAgentSeconds    = 366 * 24 * 3600 // wasmapp.MaxRunSeconds
	maxAgentMemory     = 4 << 30
	agentCloneCount    = 3
	maxAgentData       = 1024 // agentdata.MaxReply
	maxAgentHolders    = 4    // agentdata.MaxHolders
	maxAgentNodes      = 6
	maxAgentBuildPath  = 1024
	maxAgentExpiryUnix = 253402300799
)

var (
	agentName  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	agentRoute = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	// One exact commit of a public GitHub repository, and the folder in it.
	// A branch or tag. A name with a slash can't be followed.
	agentFollow = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`)
	agentCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
	agentSource = regexp.MustCompile(`^github\.com/[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}@[0-9a-f]{40}(?:/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,8}$`)
)

func ValidAgentName(name string) bool { return agentName.MatchString(name) }

// ValidAgentSource accepts no source, for an agent from a local folder, or
// one exact commit. The text is shown to the owner and never fetched from.
func ValidAgentSource(source string) bool {
	return source == "" || agentSource.MatchString(source) && !strings.Contains(source, "..")
}

// ValidAgentFollow checks what an agent follows and the newer version that
// was looked at. Only an agent with a source can follow, only a branch or a
// tag, and a newer version is another commit of the same repository and
// folder.
func ValidAgentFollow(source, follow, update string, built bool) bool {
	if follow == "" {
		return update == "" && !built
	}
	if source == "" || !ValidAgentSource(source) || !agentFollow.MatchString(follow) || strings.Contains(follow, "..") ||
		agentCommit.MatchString(follow) {
		return false
	}
	if update == "" {
		return !built
	}
	at := strings.IndexByte(source, '@') + 1
	return ValidAgentSource(update) && update != source && len(update) == len(source) &&
		update[:at] == source[:at] && update[at+40:] == source[at+40:]
}

// AgentTarget is a request that names one agent and its exact release.
type AgentTarget interface {
	ControlRequest
	GetAgent() []byte
	GetRelease() []byte
}

func checkAgentRequest(req ControlRequest) error {
	if q, ok := req.(*v1.PrepareAgentRequest); ok {
		if !ValidAgentName(q.Name) || len(q.BuildDir) > maxAgentBuildPath || !filepath.IsAbs(q.BuildDir) ||
			q.BuildDir != filepath.Clean(q.BuildDir) || !validCommitment(q.Component) || !validCommitment(q.Receipt) ||
			!validCommitment(q.Owner) || len(q.Input) > maxAgentProbe || q.Seconds == 0 || q.Seconds > maxAgentSeconds ||
			q.MemoryBytes > maxAgentMemory || q.MemoryBytes%(64<<10) != 0 || !ValidAgentSource(q.Source) {
			return ErrControl
		}
		return nil
	}
	q, ok := req.(AgentTarget)
	if !ok {
		return nil
	}
	if !validCommitment(q.GetAgent()) || !validCommitment(q.GetRelease()) {
		return ErrControl
	}
	switch q := req.(type) {
	case *v1.SignedAgentRequest:
		if len(q.Approval) == 0 || len(q.Approval) > maxAgentApproval {
			return ErrControl
		}
	case *v1.ChangeAgentRequest:
		if q.Change == v1.ChangeAgentRequest_CHANGE_UNSPECIFIED ||
			(q.Change == v1.ChangeAgentRequest_CHANGE_RESTART) != (q.Slot >= 1 && q.Slot <= agentCloneCount) || q.Slot > agentCloneCount {
			return ErrControl
		}
		// The host compares them with the agent's own source.
		text := len(q.Follow) <= 100 && len(q.Update) <= 1024
		switch q.Change {
		case v1.ChangeAgentRequest_CHANGE_FOLLOW:
			text = text && q.Update == "" && !q.Built
		case v1.ChangeAgentRequest_CHANGE_VERSION:
			text = text && q.Follow != "" && q.Update != "" && ValidAgentSource(q.Update)
		default:
			text = q.Follow == "" && q.Update == "" && !q.Built
		}
		// Only the signer's answer about the data key is carried here.
		if !text || (q.Change == v1.ChangeAgentRequest_CHANGE_DATA) != (len(q.Approval) != 0) || len(q.Approval) > maxAgentData {
			return ErrControl
		}
	case *v1.QueryAgentRequest:
		if !agentRoute.MatchString(q.Route) || len(q.Input) > maxAgentInput {
			return ErrControl
		}
	}
	return nil
}

func optionalCommitment(raw []byte) bool { return len(raw) == 0 || validCommitment(raw) }

// CheckAgent checks one snapshot without trusting the sender's summary. The
// state must agree with the clones, so no client can show more than was seen.
func CheckAgent(a *v1.Agent) error {
	if CheckKnown(a) != nil || !validCommitment(a.Id) || !ValidAgentName(a.Name) || !validCommitment(a.Owner) ||
		a.SiteUrl != "" && (len(a.Routes) != 1 || a.Routes[0] != "site" || a.SiteUrl != site.URL([32]byte(a.Owner), [32]byte(a.Id))) ||
		!validCommitment(a.Component) || !validCommitment(a.Release) || !optionalCommitment(a.Activation) ||
		len(a.Routes) == 0 || len(a.Routes) > maxAgentRoutes || a.CreatedUnix == 0 || a.ExpiresUnix <= a.CreatedUnix ||
		a.ExpiresUnix > maxAgentExpiryUnix || len(a.Clones) != agentCloneCount || !ValidAgentSource(a.Source) ||
		!ValidAgentFollow(a.Source, a.Follow, a.Update, a.UpdateBuilt) ||
		a.DataNodes > maxAgentNodes || a.DataTold > a.DataNodes || a.DataHolders > maxAgentHolders || a.DataHolders > a.DataNodes ||
		a.DataEpoch > math.MaxInt64 || a.DataEpoch == 0 && (a.DataHolders != 0 || a.DataTold != 0) || a.DataNodes == 0 && a.DataEpoch != 0 {
		return ErrControl
	}
	routes := map[string]bool{}
	for _, r := range a.Routes {
		if !agentRoute.MatchString(r) || routes[r] {
			return ErrControl
		}
		routes[r] = true
	}
	keys := map[string]bool{string(a.Owner): true}
	unique := func(key []byte) bool {
		ok := validCommitment(key) && !keys[string(key)]
		keys[string(key)] = true
		return ok
	}
	count := map[v1.Clone_State]int{}
	for i, c := range a.Clones {
		if c == nil || c.Slot != uint32(i+1) || c.State == v1.Clone_STATE_UNSPECIFIED || !unique(c.Provider) ||
			len(c.Spare) != 0 && !unique(c.Spare) || c.Replacement && len(c.Spare) == 0 || c.LeaseUnix > a.ExpiresUnix ||
			c.LeaseUnix != 0 && c.State != v1.Clone_STATE_READY && c.State != v1.Clone_STATE_SERVING && c.State != v1.Clone_STATE_CHECKING {
			return ErrControl
		}
		if _, known := v1.Clone_Problem_name[int32(c.Problem)]; !known {
			return ErrControl
		}
		if down := c.State == v1.Clone_STATE_STARTING || c.State == v1.Clone_STATE_REPLACING || c.State == v1.Clone_STATE_FAILED; !down && c.Problem != 0 {
			return ErrControl
		}
		count[c.State]++
	}
	stopped := count[v1.Clone_STATE_STOPPED] == agentCloneCount
	active := len(a.Activation) != 0
	ok := false
	switch a.State {
	case v1.Agent_STATE_PREPARED:
		ok = stopped && !active
	case v1.Agent_STATE_STOPPED, v1.Agent_STATE_EXPIRED:
		ok = stopped
	case v1.Agent_STATE_STARTING:
		ok = !stopped && count[v1.Clone_STATE_SERVING] < agentCloneCount
	case v1.Agent_STATE_READY:
		ok = !active && count[v1.Clone_STATE_READY] == agentCloneCount
	case v1.Agent_STATE_SERVING:
		ok = active && count[v1.Clone_STATE_SERVING] == agentCloneCount
	case v1.Agent_STATE_DEGRADED:
		ok = !stopped && count[v1.Clone_STATE_SERVING] < agentCloneCount
	}
	if !ok {
		return ErrControl
	}
	return nil
}

// CheckAgentEvent checks one line of an agent host's history. A clone's event
// names its slot, an agent's event names the agent, and the daemon's own
// events name neither.
func CheckAgentEvent(e *v1.AgentEvent) error {
	if e == nil || CheckKnown(e) != nil || e.AtUnix == 0 || e.AtUnix > maxAgentExpiryUnix {
		return ErrControl
	}
	named := validCommitment(e.Agent) && ValidAgentName(e.Name)
	valid := false
	switch e.Kind {
	case v1.AgentEvent_KIND_CLONE_ALIVE:
		valid = named && e.Slot >= 1 && e.Slot <= agentCloneCount
	case v1.AgentEvent_KIND_CLONE_DARK:
		valid = named && e.Slot >= 1 && e.Slot <= agentCloneCount && !e.Spare
	case v1.AgentEvent_KIND_DEPLOYED, v1.AgentEvent_KIND_STARTED, v1.AgentEvent_KIND_STOPPED, v1.AgentEvent_KIND_RETIRED, v1.AgentEvent_KIND_EXPIRED:
		valid = named && e.Slot == 0 && !e.Spare
	case v1.AgentEvent_KIND_DAEMON_STARTED, v1.AgentEvent_KIND_DAEMON_STOPPED, v1.AgentEvent_KIND_DAEMON_LOST:
		valid = len(e.Agent) == 0 && e.Name == "" && e.Slot == 0 && !e.Spare
	}
	if !valid {
		return ErrControl
	}
	return nil
}

// CheckAgentReply checks the shape of any agent reply. Other messages pass.
func CheckAgentReply(m any) error {
	valid := true
	named := func(id string) bool { return len(id) <= 128 && identifier.MatchString(id) }
	switch r := m.(type) {
	case *v1.AgentList:
		valid = len(r.Profile) <= 64 && identifier.MatchString(r.Profile) && r.Generation != 0 && r.Cursor != 0 && len(r.Agents) <= MaxAgents &&
			len(r.Events) <= MaxAgentEvents
		for i, e := range r.Events {
			valid = valid && CheckAgentEvent(e) == nil && (i == 0 || e.AtUnix >= r.Events[i-1].AtUnix)
		}
		seen := map[string]bool{}
		for _, a := range r.Agents {
			valid = valid && CheckAgent(a) == nil && !seen[string(a.GetId())]
			seen[string(a.GetId())] = true
		}
	case *v1.PreparedAgent:
		valid = named(r.RequestId) && CheckAgent(r.Agent) == nil && r.Agent.State == v1.Agent_STATE_PREPARED &&
			len(r.ReleasePayload) > 0 && len(r.ReleasePayload) <= 8192
	case *v1.AgentReply:
		valid = named(r.RequestId) && CheckAgent(r.Agent) == nil
	case *v1.AgentProof:
		valid = named(r.RequestId) && validCommitment(r.Agent) && validCommitment(r.Release) && validCommitment(r.Activation) &&
			len(r.Evidence) > 0 && len(r.Evidence) <= maxAgentEvidence
	case *v1.AgentAnswer:
		valid = named(r.RequestId) && validCommitment(r.Agent) && validCommitment(r.Release) && validCommitment(r.Activation) &&
			validCommitment(r.Provider) && r.Slot >= 1 && r.Slot <= agentCloneCount && r.Reply != nil && len(r.Reply) <= maxAgentReply
	case *v1.AgentDataPlan:
		boxes := r.Holders == "-" || len(r.Holders) != 0 && len(r.Holders)%64 == 0 && len(r.Holders) <= 64*maxAgentHolders &&
			strings.Trim(r.Holders, "0123456789abcdef") == ""
		valid = named(r.RequestId) && len(r.Network) <= 32 && identifier.MatchString(r.Network) && r.Epoch != 0 && r.Epoch <= math.MaxInt64 &&
			r.IssuedUnix != 0 && r.IssuedUnix <= maxAgentExpiryUnix && boxes
	}
	if !valid {
		return ErrControl
	}
	return nil
}

// CheckAgentTarget binds a reply to the exact agent and release of a request.
func CheckAgentTarget(req AgentTarget, requestID string, agent, release []byte) error {
	if req == nil || requestID != req.GetHeader().GetRequestId() || !bytes.Equal(agent, req.GetAgent()) || !bytes.Equal(release, req.GetRelease()) {
		return ErrControl
	}
	return nil
}

// CheckPreparedAgent binds a draft to what was asked for. The owner's signer
// independently reviews the record itself.
func CheckPreparedAgent(req *v1.PrepareAgentRequest, r *v1.PreparedAgent) error {
	if req == nil || r == nil || CheckAgentReply(r) != nil || r.RequestId != req.Header.GetRequestId() ||
		r.Agent.Name != req.Name || r.Agent.Source != req.Source || !bytes.Equal(r.Agent.Owner, req.Owner) || !bytes.Equal(r.Agent.Component, req.Component) {
		return ErrControl
	}
	if digest := sha256.Sum256(r.ReleasePayload); !bytes.Equal(digest[:], r.Agent.Release) {
		return ErrControl
	}
	return nil
}
