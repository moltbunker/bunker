package rpc

import (
	"math"
	"slices"
	"strings"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

// CheckWasmReleaseRequest checks the same bounds before a client contacts the
// node and on admission. The generation belongs to the release, not the boot.
func CheckWasmReleaseRequest(q *v1.PrepareWasmReleaseRequest) error {
	if q == nil || !validControlProof(q.Header) || !q.Public || !selectedPath(q.Directory) ||
		!validCommitment(q.Owner) || !validCommitment(q.Agent) || !validCommitment(q.Component) || !validCommitment(q.Receipt) ||
		q.Generation == 0 || q.Generation > math.MaxInt64 || q.Generation == 1 && len(q.Previous) != 0 ||
		q.Generation > 1 && !validCommitment(q.Previous) || q.Seconds == 0 || q.Seconds > maxAgentSeconds ||
		len(q.Probe) > maxAgentProbe || len(q.AdditionalRoutes) >= maxAgentRoutes ||
		len(q.Providers) != agentCloneCount || len(q.Spares) > agentCloneCount {
		return ErrControl
	}
	for i, route := range q.AdditionalRoutes {
		if !agentRoute.MatchString(route) || slices.Contains(q.AdditionalRoutes[:i], route) {
			return ErrControl
		}
	}
	// The canonical release validator also checks the Ed25519 points and
	// the precise IP and transport grammar. No address is dialled.
	keys := map[[32]byte]bool{[32]byte(q.Owner): true}
	endpoints := map[string]bool{}
	add := func(p *v1.WasmReleasePeer) bool {
		if p == nil || !validCommitment(p.Key) || keys[[32]byte(p.Key)] ||
			len(p.Endpoint) > 64 || !strings.HasPrefix(p.Endpoint, "/ip4/") ||
			strings.IndexFunc(p.Endpoint, func(r rune) bool { return r < '!' || r > '~' }) >= 0 || endpoints[p.Endpoint] {
			return false
		}
		keys[[32]byte(p.Key)], endpoints[p.Endpoint] = true, true
		return true
	}
	for i, p := range q.Providers {
		if p.GetSlot() != uint32(i+1) || !add(p) {
			return ErrControl
		}
	}
	var last uint32
	for _, p := range q.Spares {
		if p.GetSlot() <= last || p.Slot > agentCloneCount || !add(p) {
			return ErrControl
		}
		last = p.Slot
	}
	return nil
}

func CheckWasmReleaseDraft(r *v1.WasmReleaseDraft) error {
	if r == nil || len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) ||
		len(r.Payload) == 0 || len(r.Payload) > 8000 || len(r.ReceiptJson) == 0 || len(r.ReceiptJson) > 4096 {
		return ErrControl
	}
	return nil
}
