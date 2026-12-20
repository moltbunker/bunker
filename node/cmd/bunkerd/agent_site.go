//go:build (darwin && arm64 && cgo) || linux

package main

import (
	"bunker.local/node/internal/site"
	"bunker.local/node/internal/sitebuild"
	"bunker.local/node/internal/wasmapp"
)

func websiteRelease(r wasmapp.Release) bool {
	return r.Version == 3 && len(r.Routes) == 1 && r.Routes[0] == sitebuild.Route && string(r.Probe) == sitebuild.Probe
}

// Derive the address from the release on both creation and restart.
func (a *hostedAgent) configureWebsite(r wasmapp.Release) bool {
	if !websiteRelease(r) {
		return true
	}
	if a.id != r.Agent || fleetHex(r.Owner) != a.record.Owner {
		return false
	}
	a.siteURL = site.URL(r.Owner, r.Agent)
	return true
}

// On a distributed website, each host observes the other three hosts.
// Paid placements can also name a complete set of independent checkers.
// Refuse unsupported grants both at enrollment and after a restart.
func (p *fleetPlace) validSiteWatchers(r wasmapp.Release) bool {
	if p == nil || len(p.Nodes) != 0 || !websiteRelease(r) {
		return true
	}
	return len(p.Watchers) == 3 || p.Paid && len(p.Watchers) == 6
}
