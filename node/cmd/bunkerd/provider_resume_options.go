package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

var errResumeProvider = errors.New("paper provider resume unavailable")

type resumeOptions struct {
	worker, validator, plan                      string
	owner, agent, generation, digest, activation string
	releaseApproval, activationApproval          string
	requesterSelection                           string
	clockError, supplyStandby                    string
	contacts                                     []string
}

type resumeInput struct {
	worker, validator string
	release           release.Verified
	grant             routing.Grant
	listing           p2p.PaperListing
	selection         [32]byte
	supply, standby   bool
	sources           []p2p.Contact
}

func (o *resumeOptions) flags(c *cobra.Command) {
	bind := func(name string, dst *string, max int, usage string) {
		c.Flags().Func("resume-"+name, usage, func(value string) error {
			if *dst != "" || value == "" || len(value) > max {
				return errResumeProvider
			}
			*dst = value
			return nil
		})
	}
	bind("worker-sha256", &o.worker, 64, "Pinned provider worker SHA-256 in lowercase hex")
	bind("validator-sha256", &o.validator, 64, "Pinned provider validator SHA-256 in lowercase hex")
	bind("plan", &o.plan, unix.PathMax-1, "Existing paper-index YAML manifest for this provider")
	bind("owner", &o.owner, 64, "Independently trusted release owner public key in lowercase hex")
	bind("agent", &o.agent, 64, "Expected agent ID in lowercase hex")
	bind("generation", &o.generation, 19, "Expected positive decimal release generation")
	bind("release", &o.digest, 64, "Expected release SHA-256 in lowercase hex")
	bind("release-approval", &o.releaseApproval, unix.PathMax-1, "Owner release approval file in lowercase hex")
	bind("activation", &o.activation, 64, "Expected activation schedule SHA-256 in lowercase hex")
	bind("activation-approval", &o.activationApproval, unix.PathMax-1, "Owner activation approval file in lowercase hex")
	bind("requester-selection", &o.requesterSelection, 64, "Resume this requester's committed first slot using its locked selection SHA-256")
	bind("clock-error-ms", &o.clockError, 8, "Independent clock error bound in milliseconds (1 to 86400000), required only for a four-provider handover")
	bind("supply-standby", &o.supplyStandby, 128, "Allow slot 2 or 3 to supply the invited standby with the specified lease ID")
	c.Flags().Func("resume-contact", "PEERHEX@LOOPBACK_MULTIADDR for each listener in signed order, including this node and any standby", func(value string) error {
		if value == "" || len(value) > 64+1+64 || len(o.contacts) >= 8 {
			return errResumeProvider
		}
		o.contacts = append(o.contacts, value)
		return nil
	})
}

// A directory listing describes all signed slots. It cannot change local
// invitations. The caller must bind the actual peer identity and listeners
// to the selected slot under the locked profile before serving.
func resumeContacts(cfg p2p.Config, grant routing.Grant, values []string, hybrid bool) ([]p2p.Contact, error) {
	members := grant.Members()
	if (len(members) != 3 && len(members) != 4) || len(values) < len(members) || len(values) > 2*len(members) {
		return nil, errResumeProvider
	}
	contacts := make([]p2p.Contact, 0, len(members))
	seen := make(map[string]bool)
	local := false
	for i, m := range members {
		c := p2p.Contact{PublicKey: m.Slot.Provider[:]}
		prefix := hex.EncodeToString(c.PublicKey) + "@"
		for len(values) > 0 && strings.HasPrefix(values[0], prefix) {
			addr := values[0][len(prefix):]
			if seen[addr] {
				return nil, errResumeProvider
			}
			seen[addr] = true
			c.Addrs = append(c.Addrs, addr)
			values = values[1:]
		}
		endpoint, err := p2p.ReadinessEndpoint(cfg.Network, c)
		if err != nil || endpoint != m.Endpoint {
			return nil, errResumeProvider
		}
		if (i == 0) == hybrid {
			bound, err := p2p.ReadinessEndpoint(cfg.Network, p2p.Contact{PublicKey: c.PublicKey, Addrs: cfg.Listen})
			if err != nil {
				return nil, errResumeProvider
			}
			local = local || bound == m.Endpoint
		}
		contacts = append(contacts, c)
	}
	if len(values) != 0 || !local {
		return nil, errResumeProvider
	}
	return contacts, nil
}

// resumeContacts has already verified every signed listener set, including
// the local one. The profile's public key must still match it at startup.
// Contact publication alone never adds a peer to the invitation list.
func (r *resumeInput) bindHandover(cfg p2p.Config, supply string, now time.Time) error {
	members := r.grant.Members()
	if len(members) != 4 || len(r.listing.Contacts) != 4 || !r.grant.ValidAt(now) {
		return errResumeProvider
	}
	if r.selection != [32]byte{} {
		var selected [4]routing.SelectionMember
		for i, m := range members {
			selected[i] = routing.SelectionMember{Slot: m.Slot, Endpoint: m.Endpoint}
		}
		expected, err := routing.SelectHandover(r.release, members[0].Slot.Deployment, selected)
		if err != nil || expected != r.selection || supply != "" || r.grant.Check(members[0], now) != nil {
			return errResumeProvider
		}
		return nil
	}
	d := members[3]
	bound, err := p2p.ReadinessEndpoint(cfg.Network, p2p.Contact{PublicKey: d.Slot.Provider[:], Addrs: cfg.Listen})
	if err != nil {
		return errResumeProvider
	}
	invited := func(m routing.Member) bool {
		for _, key := range cfg.Invited {
			if bytes.Equal(key, m.Slot.Provider[:]) {
				return true
			}
		}
		return false
	}
	if bound == d.Endpoint {
		if supply != "" {
			return errResumeProvider
		}
		// D may bind early to fetch, or use only its retained object if
		// neither replica was invited. Neither grants permission to serve.
		r.standby = true
		for i := 1; i <= 2; i++ {
			if invited(members[i]) {
				c := r.listing.Contacts[i]
				r.sources = append(r.sources, p2p.Contact{PublicKey: bytes.Clone(c.PublicKey), Addrs: slices.Clone(c.Addrs)})
			}
		}
		return nil
	}
	// Only the two full-window replicas remain possible local listeners.
	if supply != "" {
		if supply != d.Slot.ID || !invited(d) {
			return errResumeProvider
		}
		r.supply = true
	}
	return nil
}

func resumeApproval(ctx context.Context, path string, limit int) ([]byte, error) {
	text, err := readerFile(ctx, path, 2*limit+1)
	if err != nil {
		return nil, errResumeProvider
	}
	raw, err := identity.DecodeApproval(text)
	if err != nil || len(raw) > limit {
		return nil, errResumeProvider
	}
	return raw, nil
}

// Verify offline before opening the profile. A signed schedule alone cannot
// initialize a release head, recreate an expired lease or authorize a worker.
func (o resumeOptions) load(ctx context.Context, cfg p2p.Config) (input *resumeInput, err error) {
	if o.worker == "" && o.validator == "" && o.plan == "" && o.owner == "" && o.agent == "" &&
		o.generation == "" && o.digest == "" && o.activation == "" && o.releaseApproval == "" &&
		o.activationApproval == "" && o.requesterSelection == "" && o.clockError == "" && o.supplyStandby == "" && len(o.contacts) == 0 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	defer func() {
		if cause := ctx.Err(); cause != nil {
			input, err = nil, cause
		}
	}()
	n, err := strconv.ParseUint(o.generation, 10, 63)
	var skew time.Duration
	if o.clockError != "" {
		ms := stageNumber(o.clockError)
		if ms == 0 || ms > 86400000 {
			return nil, errResumeProvider
		}
		skew = time.Duration(ms) * time.Millisecond
	} else if o.supplyStandby != "" {
		return nil, errResumeProvider
	}
	pin := release.Pin{Network: cfg.Network, Generation: n}
	var worker, validator, activation [32]byte
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != o.generation ||
		!cfg.Enabled || cfg.Network != "research" || cfg.OutboundOnly || cfg.ProbeRelay ||
		!readerDigest(o.worker, &worker) || !readerDigest(o.validator, &validator) || worker == validator ||
		!readerDigest(o.owner, &pin.Owner) || !records.ValidIssuer(pin.Owner[:]) ||
		!readerDigest(o.agent, &pin.Agent) || !readerDigest(o.digest, &pin.Digest) ||
		!readerDigest(o.activation, &activation) || activation == pin.Digest ||
		o.plan == "" || o.releaseApproval == "" || o.activationApproval == "" || len(o.contacts) < 3 {
		return nil, errResumeProvider
	}
	raw, err := readerFile(ctx, o.plan, manifest.MaxBytes)
	if err != nil {
		return nil, errResumeProvider
	}
	plan, err := manifest.ParseYAML(raw)
	if err != nil || !plan.PaperProfile() || plan.Network.Alias != cfg.Network {
		return nil, errResumeProvider
	}
	r := &resumeInput{worker: o.worker, validator: o.validator}
	if o.requesterSelection != "" && !readerDigest(o.requesterSelection, &r.selection) {
		return nil, errResumeProvider
	}
	r.listing.Release, err = resumeApproval(ctx, o.releaseApproval, release.MaxEnvelope)
	if err != nil {
		return nil, err
	}
	r.listing.Activation, err = resumeApproval(ctx, o.activationApproval, routing.MaxEnvelope)
	if err != nil {
		return nil, err
	}
	r.release, err = release.Verify(ctx, plan, pin, r.listing.Release, time.Now())
	if err != nil {
		return nil, errResumeProvider
	}
	if skew == 0 {
		r.grant, err = routing.Recover(ctx, r.release, activation, r.listing.Activation, time.Now())
	} else {
		r.grant, err = routing.RecoverWithSkew(ctx, r.release, activation, r.listing.Activation, time.Now(), skew)
	}
	if err != nil {
		return nil, errResumeProvider
	}
	r.listing.Contacts, err = resumeContacts(cfg, r.grant, o.contacts, r.selection != [32]byte{})
	if err != nil {
		return nil, err
	}
	if skew != 0 {
		if err := r.bindHandover(cfg, o.supplyStandby, time.Now()); err != nil {
			return nil, err
		}
	}
	return r, nil
}
