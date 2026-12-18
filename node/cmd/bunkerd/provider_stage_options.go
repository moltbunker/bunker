package main

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

var errStageProvider = errors.New("paper provider staging unavailable")

type paperOptions struct {
	worker, validator, plan           string
	owner, agent, generation, digest  string
	releaseApproval, history, genesis string
}

type stageOptions struct {
	paperOptions
	provider, deployment, job, lease, slot string
	startMS, endMS, storageBytes, traffic  string
}

type paperInput struct {
	worker, validator string
	approval          []byte
	release           release.Verified
	history           release.History
}

type stageInput struct {
	paperInput
	slot    peer.LeaseSlot
	standby bool
}

type bindPaperFlag func(name string, dst *string, max int, usage string)

func paperFlags(c *cobra.Command, prefix string, invalid error) bindPaperFlag {
	return func(name string, dst *string, max int, usage string) {
		c.Flags().Func(prefix+name, usage, func(value string) error {
			if *dst != "" || value == "" || len(value) > max {
				return invalid
			}
			*dst = value
			return nil
		})
	}
}

func (o *paperOptions) flags(bind bindPaperFlag) {
	bind("worker-sha256", &o.worker, 64, "Pinned provider worker SHA-256 in lowercase hex")
	bind("validator-sha256", &o.validator, 64, "Pinned provider validator SHA-256 in lowercase hex")
	o.releaseFlags(bind)
}

func (o *paperOptions) releaseFlags(bind bindPaperFlag) {
	bind("plan", &o.plan, unix.PathMax-1, "Reference paper-index YAML manifest for staging")
	bind("owner", &o.owner, 64, "Independently trusted release owner public key in lowercase hex")
	bind("agent", &o.agent, 64, "Expected agent ID in lowercase hex")
	bind("generation", &o.generation, 19, "Expected positive decimal release generation")
	bind("release", &o.digest, 64, "Expected release SHA-256 in lowercase hex")
	bind("release-approval", &o.releaseApproval, unix.PathMax-1, "Owner release approval file in lowercase hex")
	bind("history", &o.history, unix.PathMax-1, "All prior approvals from generation 1, one lowercase hex envelope per line (required after generation 1)")
	bind("genesis", &o.genesis, 64, "Independently trusted first release SHA-256 in lowercase hex (required after generation 1)")
}

func (o *stageOptions) flags(c *cobra.Command) {
	bind := paperFlags(c, "stage-", errStageProvider)
	o.paperOptions.flags(bind)
	bind("provider", &o.provider, 64, "This provider's public peer key in lowercase hex")
	bind("deployment", &o.deployment, 36, "Expected deployment ID for the sole invited requester")
	bind("job", &o.job, 128, "Expected job ID")
	bind("lease", &o.lease, 128, "Expected lease ID")
	bind("slot", &o.slot, len("standby"), "Remote slot 2 or 3, or standby to reserve the later slot-one interval only")
	bind("start-ms", &o.startMS, 19, "Inclusive lease start in Unix milliseconds")
	bind("end-ms", &o.endMS, 19, "Exclusive lease end in Unix milliseconds")
	bind("storage-bytes", &o.storageBytes, 19, "Storage budget for this lease in bytes")
	bind("traffic-bytes-per-second", &o.traffic, 19, "Traffic budget for this lease in bytes per second")
}

// All numeric fields require a positive decimal value. Zero always fails
// the associated generation, time, slot or capacity check.
func stageNumber(s string) uint64 {
	n, err := strconv.ParseUint(s, 10, 63)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0
	}
	return n
}

// Unlike resume, staging has no signed listener commitment yet. Only the
// two canonical ephemeral listener forms can bypass dial-address validation.
// p2p.Start validates and binds the actual addresses before any probes.
func stageListeners(cfg p2p.Config, provider [32]byte) bool {
	if len(cfg.Listen) < 1 || len(cfg.Listen) > 2 {
		return false
	}
	const tcp = "/ip4/127.0.0.1/tcp/"
	for i, addr := range cfg.Listen {
		if i > 0 && strings.HasPrefix(cfg.Listen[0], tcp) == strings.HasPrefix(addr, tcp) {
			return false
		}
		if addr != tcp+"0" && addr != "/ip4/127.0.0.1/udp/0/quic-v1" &&
			p2p.ValidateContact(p2p.Contact{PublicKey: provider[:], Addrs: []string{addr}}) != nil {
			return false
		}
	}
	return true
}

func (o stageOptions) expectedSlot(cfg p2p.Config, pin release.Pin) (peer.LeaseSlot, error) {
	if !cfg.Enabled || cfg.Network != "research" || cfg.OutboundOnly || cfg.ProbeRelay ||
		len(cfg.Invited) != 1 || !records.ValidIssuer(cfg.Invited[0]) {
		return peer.LeaseSlot{}, errStageProvider
	}
	var number uint32
	switch o.slot {
	case "2", "3":
		number = uint32(stageNumber(o.slot))
	case "standby":
		number = 1
	default:
		return peer.LeaseSlot{}, errStageProvider
	}
	limits, worker, _ := runtime.PaperRequirements()
	s := peer.LeaseSlot{
		Network: pin.Network, Requester: [32]byte(cfg.Invited[0]), Agent: pin.Agent, Release: pin.Digest,
		Deployment: o.deployment, Job: o.job, ID: o.lease, Slot: number, Generation: pin.Generation,
		StartsMS: int64(stageNumber(o.startMS)), EndsMS: int64(stageNumber(o.endMS)),
		Limits: limits, WorkerMemoryBytes: worker, StorageBytes: stageNumber(o.storageBytes),
		TrafficBytesPerSecond: stageNumber(o.traffic), Privacy: "public", Cancellation: peer.ReleaseRule,
	}
	if !readerDigest(o.provider, &s.Provider) || !s.Valid() || s.Provider == s.Requester ||
		s.Provider == pin.Owner || s.Requester == pin.Owner || !stageListeners(cfg, s.Provider) ||
		s.StorageBytes < paper.ComponentBytes || s.TrafficBytesPerSecond < paper.MaxExchangeBytes {
		return peer.LeaseSlot{}, errStageProvider
	}
	return s, nil
}

// Validate a proposed remote slot offline. The locked profile still has to
// match the provider key, admit the exact lease and verify the fetched bytes.
// No reader state, activation or serving authority is inferred here.
func (o stageOptions) load(ctx context.Context, cfg p2p.Config) (input *stageInput, err error) {
	if o == (stageOptions{}) {
		return nil, nil
	}
	verified, err := o.paperOptions.verify(ctx, cfg)
	if err != nil {
		return nil, err
	}
	v := verified.release
	s, err := o.expectedSlot(cfg, v.Pin())
	standby := o.slot == "standby"
	if err != nil || v.Limits() != s.Limits || s.StartsMS < v.Issued()*1000 || s.EndsMS > v.Expires()*1000 ||
		standby && s.StartsMS == v.Issued()*1000 || time.Now().UnixMilli() >= s.EndsMS {
		return nil, errStageProvider
	}
	return &stageInput{paperInput: *verified, slot: s, standby: standby}, nil
}

// Both sides verify the same release and its complete signed ancestry
// before opening the profile. This check grants no staging authority.
func (o paperOptions) verify(ctx context.Context, cfg p2p.Config) (input *paperInput, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var worker, validator [32]byte
	if !readerDigest(o.worker, &worker) || !readerDigest(o.validator, &validator) || worker == validator {
		return nil, errStageProvider
	}
	return o.verifyRelease(ctx, cfg.Network)
}

func (o paperOptions) verifyRelease(ctx context.Context, network string) (input *paperInput, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	defer func() {
		if cause := ctx.Err(); cause != nil {
			input, err = nil, cause
		}
	}()
	pin := release.Pin{Network: network, Generation: stageNumber(o.generation)}
	var genesis [32]byte
	if !readerDigest(o.owner, &pin.Owner) || !records.ValidIssuer(pin.Owner[:]) ||
		!readerDigest(o.agent, &pin.Agent) || !readerDigest(o.digest, &pin.Digest) ||
		pin.Generation == 0 || pin.Generation > release.MaxHistory+1 ||
		(pin.Generation == 1 && (o.history != "" || o.genesis != "")) ||
		(pin.Generation > 1 && (o.history == "" || !readerDigest(o.genesis, &genesis))) {
		return nil, errStageProvider
	}
	raw, err := readerFile(ctx, o.plan, manifest.MaxBytes)
	if err != nil {
		return nil, errStageProvider
	}
	plan, err := manifest.ParseYAML(raw)
	if err != nil || !plan.PaperProfile() || plan.Network.Alias != network {
		return nil, errStageProvider
	}
	approval, err := resumeApproval(ctx, o.releaseApproval, release.MaxEnvelope)
	if err != nil {
		return nil, errStageProvider
	}
	v, err := release.Verify(ctx, plan, pin, approval, time.Now())
	if err != nil || !v.CanStart() || !routing.ReferenceProfile(v) ||
		!paper.QualifiedComponent(v.Component(), v.Size()) {
		return nil, errStageProvider
	}
	r := &paperInput{worker: o.worker, validator: o.validator, approval: approval, release: v}
	if pin.Generation > 1 {
		prior, err := readerHistory(ctx, o.history, pin.Generation)
		if err != nil {
			return nil, errStageProvider
		}
		r.history, err = release.VerifyHistory(ctx, plan, v, genesis, prior, time.Now())
		if err != nil {
			return nil, errStageProvider
		}
	}
	if v.Valid(pin, time.Now()) != nil {
		return nil, errStageProvider
	}
	return r, nil
}
