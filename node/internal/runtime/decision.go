package runtime

import (
	"bytes"
	"crypto/sha256"
	"regexp"
	"unicode/utf8"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/rpc"
	wire "bunker.local/node/internal/rpc/workerv1"
)

var (
	bindingName = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")
	requestID   = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
)

func (g invocationGrant) accepts(req *wire.Invoke) bool {
	if !admissible(req) || rpc.CheckKnown(req) != nil || g.Workload == (policy.Digest{}) ||
		g.Component == (policy.Digest{}) || !bytes.Equal(req.ComponentSha256, g.Component[:]) ||
		sha256.Sum256(req.Component) != g.Component || !requestID.MatchString(req.RequestId) {
		return false
	}
	e, l := req.Event, req.Limits
	// No broker exists yet. A completion cannot be claimed by an ordinary
	// sender, even with a nonempty caused_by value.
	if e.Kind != g.Event || (e.Kind != wire.Event_KIND_MESSAGE && e.Kind != wire.Event_KIND_REQUEST &&
		e.Kind != wire.Event_KIND_TIMER) || e.CausedBy != nil || !requestID.MatchString(e.Id) ||
		!utf8.ValidString(e.Route) || len(e.Payload) > int(g.Limits.InputBytes) {
		return false
	}
	if g.Limits.AmountMicrounits != 0 || l.WasmMemoryBytes > g.Limits.WasmMemoryBytes ||
		l.Fuel > g.Limits.Fuel || l.WallMs > g.Limits.WallMS || l.ReplyBytes > g.Limits.ReplyBytes ||
		l.StateBytes > g.StateBytes || l.EffectsPerEvent > g.EffectsPerEvent ||
		len(g.Bindings) > rpc.MaxEffects || (len(g.Bindings) == 0) != (g.EffectsPerEvent == 0) {
		return false
	}
	seen := make(map[string]bool, len(g.Bindings))
	for _, grant := range g.Bindings {
		if !bindingName.MatchString(grant.Name) || seen[grant.Name] || grant.PayloadBytes > 1<<20 ||
			grant.Kind < wire.Effect_KIND_SEND || grant.Kind > wire.Effect_KIND_START_SERVICE {
			return false
		}
		seen[grant.Name] = true
	}
	return true
}

// The worker stream has a global transport bound. A launch may have much
// smaller ceilings. Reject the entire proposal before returning any bytes.
func (g invocationGrant) validate(req *wire.Invoke, result *wire.Result) error {
	if result == nil || result.RequestId != req.RequestId || rpc.CheckKnown(result) != nil {
		return ErrProtocol
	}
	d := result.GetDecision()
	if d == nil {
		switch result.GetFailure() {
		case wire.Failure_FAILURE_MALFORMED, wire.Failure_FAILURE_UNSUPPORTED,
			wire.Failure_FAILURE_TEMPORARY, wire.Failure_FAILURE_LIMIT,
			wire.Failure_FAILURE_INVALID_ARTIFACT, wire.Failure_FAILURE_TRAP:
			return nil
		default:
			return ErrProtocol
		}
	}
	l := req.Limits
	if l.StateBytes == 0 && d.NextState != nil {
		return ErrDenied
	}
	if len(d.NextState) > int(l.StateBytes) || len(d.Reply) > int(l.ReplyBytes) || len(d.Effects) > int(l.EffectsPerEvent) {
		return ErrOutput
	}
	left := 1 << 20
	for _, effect := range d.Effects {
		if effect == nil || !bindingName.MatchString(effect.Binding) {
			return ErrDenied
		}
		permitted := false
		for _, grant := range g.Bindings {
			if grant.Kind == effect.Kind && grant.Name == effect.Binding {
				if len(effect.Payload) > int(grant.PayloadBytes) || len(effect.Payload) > left {
					return ErrOutput
				}
				left -= len(effect.Payload)
				permitted = true
				break
			}
		}
		if !permitted {
			return ErrDenied
		}
	}
	return nil
}
