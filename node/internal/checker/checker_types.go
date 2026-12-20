//go:build darwin || linux

package checker

import "time"

// Schedule is chosen at checker startup. The coordinator cannot change the
// number of observations or the local delay through its input stream.
type Schedule struct {
	Observations int
	Interval     time.Duration
}

// Request is a trusted coordinator's selection of the exact signed release
// and its three payout assignments. A zero-based service hour is mandatory.
type Request struct {
	Owner, Agent, Release, Signed, Approval string
	Escrow                                  string
	Providers                               []string
	Hour                                    *uint32
}

// Each slot stands alone. An empty signature means there was no verified
// reply in the probe interval. No negative vote or penalty is generated.
type Report struct {
	Peer, Agent, Release                   string
	Exchanges, Observed, Votes, Signatures [3]string
	// One row per round in slot order, only for a multi-round decision.
	// Empty entries are missing or invalid observations.
	Samples [][3]string `json:"Samples,omitempty"`
}
