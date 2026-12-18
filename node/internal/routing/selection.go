//go:build darwin || linux

package routing

import (
	"crypto/sha256"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime/paper"
)

// SelectPlacement commits to the three proposed members in slot order.
// The caller must pin endpoints, check the current release and clock, and
// persist the decision before requesting leases. This digest grants no rights.
func SelectPlacement(v release.Verified, deployment string, members [memberCount]SelectionMember) ([32]byte, error) {
	if _, _, err := placementWindow(v, deployment, members); err != nil {
		return [32]byte{}, err
	}
	pin := v.Pin()
	return selectionDigest(pin, v.PlanDigest(), deployment, members)
}

// MatchesSelection checks the integrity of a previously validated local
// commitment. Live release authorization remains an independent check.
func MatchesSelection(digest [32]byte, pin release.Pin, plan [32]byte, deployment string, members [memberCount]SelectionMember) bool {
	computed, err := selectionDigest(pin, plan, deployment, members)
	return err == nil && computed == digest && digest != [32]byte{}
}

// MatchesSelectedLaunch checks whether a previously recorded activation
// covers these committed members. It never issues a grant. Local serving
// still requires a verified release, lease, grant and fresh health checks.
func MatchesSelectedLaunch(pin release.Pin, plan [32]byte, deployment string, members [memberCount]SelectionMember, receipts [memberCount][32]byte, digest [32]byte, signed []byte, now time.Time) bool {
	if len(signed) == 0 || len(signed) > MaxEnvelope || digest == [32]byte{} {
		return false
	}
	approval, err := records.OpenTyped[launchApproval](signed, pin.Owner[:])
	a := approval.Schedule
	if err != nil || approval.Domain != "bunker/paper-launch-approval" || approval.Version != 1 || approval.Digest != digest ||
		approval.Evidence == [32]byte{} || a.Domain != "bunker/paper-activation" || a.Version != 1 ||
		a.Network != pin.Network || a.Owner != pin.Owner || a.Agent != pin.Agent || a.Generation != pin.Generation ||
		a.Release != pin.Digest || a.Deployment != deployment || a.Plan != plan || !inWindow(now, a.IssuedMS, a.ExpiresMS) {
		return false
	}
	for i, m := range members {
		committed := a.Members[i]
		if committed.Slot != m.Slot || committed.Endpoint != m.Endpoint || committed.Receipt == [32]byte{} || committed.Receipt != receipts[i] ||
			m.Slot.StartsMS > a.IssuedMS || m.Slot.EndsMS < a.ExpiresMS {
			return false
		}
	}
	raw, err := records.Canonical(a)
	return err == nil && sha256.Sum256(raw) == digest
}

func selectionDigest(pin release.Pin, plan [32]byte, deployment string, members [memberCount]SelectionMember) ([32]byte, error) {
	raw, err := records.Canonical(selection{
		Domain: "bunker/paper-selection", Version: 1, Network: pin.Network, Owner: pin.Owner,
		Agent: pin.Agent, Generation: pin.Generation, Release: pin.Digest, Plan: plan,
		Deployment: deployment, Members: members,
	})
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256(raw), nil
}

// placementWindow applies the same fixed profile before reservation and
// before activation. Only a nonempty interval common to all slots can serve.
func placementWindow(v release.Verified, deployment string, members [memberCount]SelectionMember) (int64, int64, error) {
	p, pin := v.Placement(), v.Pin()
	if !v.CanStart() || !referenceProfile(v) || v.PlanDigest() == [32]byte{} ||
		p.DesiredInstances != memberCount || p.LocalIfAvailable != 1 || p.RemoteIfAvailable != 2 ||
		p.MinimumReady != 2 || p.RemoteStorageCopies != 2 || p.ProviderClass != "interruptible" ||
		p.MaxSpendMicrounits != 0 || p.DurationSeconds == 0 || p.DurationSeconds > 86400 {
		return 0, 0, ErrInvalid
	}
	return memberWindow(pin, deployment, members, v.Limits(), v.Size(), v.Issued()*1000, v.Expires()*1000)
}

func memberWindow(pin release.Pin, deployment string, members [memberCount]SelectionMember, limits manifest.Limits, size uint32, issued, expires int64) (int64, int64, error) {
	start, end := issued, expires
	for i, m := range members {
		if !validMember(pin, deployment, m, members[:i], uint32(i+1), limits, size, issued, expires) {
			return 0, 0, ErrInvalid
		}
		start, end = max(start, m.Slot.StartsMS), min(end, m.Slot.EndsMS)
	}
	if start >= end {
		return 0, 0, ErrInvalid
	}
	return start, end, nil
}

func validMember(pin release.Pin, deployment string, m SelectionMember, prior []SelectionMember, number uint32, limits manifest.Limits, size uint32, issued, expires int64) bool {
	l := m.Slot
	if !l.Valid() || l.Network != pin.Network || l.Agent != pin.Agent || l.Generation != pin.Generation ||
		l.Release != pin.Digest || l.Deployment != deployment || l.Slot != number ||
		(l.Provider == l.Requester) != (len(prior) == 0) || l.Provider == pin.Owner ||
		l.Limits != limits || l.WorkerMemoryBytes < 512<<20 || l.StorageBytes < uint64(max(size, paper.ComponentBytes)) ||
		l.TrafficBytesPerSecond < paper.MaxExchangeBytes ||
		l.StartsMS < issued || l.EndsMS > expires || m.Endpoint == [32]byte{} {
		return false
	}
	for _, other := range prior {
		if l.Requester != other.Slot.Requester || l.Provider == other.Slot.Provider ||
			l.ID == other.Slot.ID || l.Job == other.Slot.Job || m.Endpoint == other.Endpoint {
			return false
		}
	}
	return true
}
