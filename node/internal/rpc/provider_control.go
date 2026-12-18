package rpc

import (
	"regexp"

	v1 "bunker.local/node/internal/rpc/controlv1"
)

var providerRevision = regexp.MustCompile(`^[0-9a-f]{64}$`)

func providerPreset(value string) bool {
	switch value {
	case "paused", "local", "standard", "expanded":
		return true
	}
	return false
}

// CheckProviderControlRequest accepts only a fixed installation check, a
// managed preset read, or a revision-bound update. No paths cross this RPC.
func CheckProviderControlRequest(q *v1.ProviderControlRequest) error {
	if q == nil || q.Header == nil || !validSnapshotHeader(q.Header, q.Generation) {
		return ErrControl
	}
	switch q.Action {
	case "check", "read":
		if q.Preset == "" && q.Revision == "" {
			return nil
		}
	case "save":
		if providerPreset(q.Preset) && providerRevision.MatchString(q.Revision) {
			return nil
		}
	}
	return ErrControl
}

// CheckProviderControlReply rejects mixed replies, partial successes and
// diagnostic text. The check is for the single bundled paper lease only.
func CheckProviderControlReply(r *v1.ProviderControlReply) error {
	if CheckKnown(r) != nil || len(r.Profile) > 64 || !identifier.MatchString(r.Profile) ||
		len(r.RequestId) > 128 || !identifier.MatchString(r.RequestId) || r.Generation == 0 {
		return ErrControl
	}
	switch r.Action {
	case "check":
		if r.Preset != "" || r.Revision != "" {
			return ErrControl
		}
		switch r.State {
		case "passed":
			if r.StorageBytes >= 29083 && r.StorageBytes <= 256<<20 {
				return nil
			}
		case "capacity", "telemetry", "installation", "timeout", "unknown":
			if r.StorageBytes == 0 {
				return nil
			}
		}
	case "read", "save":
		if r.StorageBytes != 0 {
			return ErrControl
		}
		switch r.State {
		case "ready":
			if (providerPreset(r.Preset) || r.Action == "read" && r.Preset == "unset") && providerRevision.MatchString(r.Revision) {
				return nil
			}
		case "profile_busy", "operator_settings", "limits_conflict", "unknown":
			if r.Preset == "" && r.Revision == "" {
				return nil
			}
		}
	}
	return ErrControl
}

// CheckProviderControl binds a reply to the exact authenticated request.
func CheckProviderControl(q *v1.ProviderControlRequest, r *v1.ProviderControlReply) error {
	if CheckRequest(q) != nil || CheckProviderControlReply(r) != nil ||
		r.Profile != q.Header.Profile || r.Generation != q.Generation ||
		r.RequestId != q.Header.RequestId || r.Action != q.Action ||
		q.Action == "save" && r.State == "ready" && (r.Preset != q.Preset || r.Revision == q.Revision) {
		return ErrControl
	}
	return nil
}
