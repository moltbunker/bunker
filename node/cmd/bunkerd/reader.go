package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"bunker.local/node/internal/appclient"
	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/storage"
)

var errReader = errors.New("public paper reader unavailable")

type readerOptions struct {
	plan, releaseApproval, activationApproval    string
	owner, agent, generation, digest, activation string
	history, genesis                             string
	rejoinDeployment, rejoinSelection            string
	seeds, watchers                              []string
	clockError                                   time.Duration
}

func (o *readerOptions) flags(c *cobra.Command) {
	bind := func(name string, dst *string, max int, usage string) {
		c.Flags().Func("reader-"+name, usage, func(value string) error {
			if value == "" || len(value) > max || *dst != "" {
				return errReader
			}
			*dst = value
			return nil
		})
	}
	bind("plan", &o.plan, unix.PathMax-1, "Public paper-index YAML manifest file for the research reader")
	bind("release-approval", &o.releaseApproval, unix.PathMax-1, "Owner release approval file in lowercase hex")
	bind("activation-approval", &o.activationApproval, unix.PathMax-1, "Owner activation approval file in lowercase hex")
	bind("rejoin-deployment", &o.rejoinDeployment, 36, "Original hybrid deployment ID for read-only rejoin after handover")
	bind("rejoin-selection", &o.rejoinSelection, 64, "Original four-member selection SHA-256 for read-only rejoin")
	bind("owner", &o.owner, 64, "Independently trusted reader owner public key in lowercase hex")
	bind("agent", &o.agent, 64, "Expected reader agent ID in lowercase hex")
	bind("generation", &o.generation, 19, "Expected positive decimal release generation for the reader")
	bind("release", &o.digest, 64, "Expected release SHA-256 in lowercase hex")
	bind("activation", &o.activation, 64, "Expected activation schedule SHA-256 in lowercase hex")
	bind("history", &o.history, unix.PathMax-1, "Prior release approvals, one lowercase hex envelope per line from generation 1 (requires --reader-genesis)")
	bind("genesis", &o.genesis, 64, "Independently trusted first release SHA-256 in lowercase hex (requires --reader-history)")
	c.Flags().Func("reader-clock-error-ms", "Local clock error bound in milliseconds, 1 to 86400000 (v2 handover only)", func(value string) error {
		ms := stageNumber(value)
		if o.clockError != 0 || ms == 0 || ms > 86400000 {
			return errReader
		}
		o.clockError = time.Duration(ms) * time.Millisecond
		return nil
	})
	c.Flags().Func("reader-watcher", "Permit reports from this separately invited watcher public key (repeat up to 16 times)", func(value string) error {
		var key [32]byte
		if len(o.watchers) >= 16 || !readerDigest(value, &key) || !records.ValidIssuer(key[:]) {
			return errReader
		}
		o.watchers = append(o.watchers, value)
		return nil
	})
	c.Flags().Func("reader-seed", "Invited reader seed PEERHEX@LOOPBACK_MULTIADDR (repeat per address, up to three peers or four with --reader-clock-error-ms)", func(value string) error {
		// Defer the profile-specific limit so the clock flag may come last.
		if value == "" || len(value) > 64+1+64 || len(o.seeds) >= 8 {
			return errReader
		}
		o.seeds = append(o.seeds, value)
		return nil
	})
}

func readerDigest(s string, dst *[32]byte) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.Decode(dst[:], []byte(s))
	return err == nil && *dst != [32]byte{} && hex.EncodeToString(dst[:]) == s
}

// Keep the first occurrence of each peer as its position in the fallback
// order. A seed never adds an invitation or relaxes transport address checks.
func readerSeeds(cfg p2p.Config, values []string, handover bool) ([]p2p.Contact, error) {
	limit := 3
	if handover {
		limit = 4
	}
	if !cfg.Enabled || cfg.Network != "research" || len(values) < 1 || len(values) > 2*limit {
		return nil, errReader
	}
	var seeds []p2p.Contact
	indices := make(map[string]int)
	for _, value := range values {
		key, addr, ok := strings.Cut(value, "@")
		if !ok || len(key) != 64 || len(addr) > 64 {
			return nil, errReader
		}
		i, exists := indices[key]
		if !exists {
			i = len(seeds)
			if i >= limit {
				return nil, errReader
			}
			for _, invited := range cfg.Invited {
				if key == hex.EncodeToString(invited) {
					seeds = append(seeds, p2p.Contact{PublicKey: invited})
					break
				}
			}
			if len(seeds) == i {
				return nil, errReader
			}
			indices[key] = i
		}
		seeds[i].Addrs = append(seeds[i].Addrs, addr)
	}
	for _, seed := range seeds {
		if p2p.ValidateContact(seed) != nil {
			return nil, errReader
		}
	}
	return seeds, nil
}

// Preserve the supplied order. OpenReader verifies the signatures and chain
// against the independently pinned genesis and current release.
func readerHistory(ctx context.Context, path string, generation uint64) ([][]byte, error) {
	if generation < 2 || generation > release.MaxHistory+1 {
		return nil, errReader
	}
	count := int(generation - 1)
	text, err := readerFile(ctx, path, count*(2*release.MaxEnvelope+1))
	if err != nil {
		return nil, err
	}
	lf := []byte{'\n'}
	history := make([][]byte, 0, count)
	for line := range bytes.SplitSeq(bytes.TrimSuffix(text, lf), lf) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(history) == count || len(line) == 0 || len(line) > 2*release.MaxEnvelope {
			return nil, errReader
		}
		raw, err := identity.DecodeApproval(line)
		if err != nil {
			return nil, errReader
		}
		history = append(history, raw)
	}
	if len(history) != count {
		return nil, errReader
	}
	return history, nil
}

// load checks operator input before opening a profile or starting transport.
// Only OpenReader may authenticate the envelopes and bind the local reader.
func (o readerOptions) load(ctx context.Context, cfg p2p.Config) (*appclient.ReaderConfig, error) {
	rejoin := o.rejoinDeployment != "" || o.rejoinSelection != ""
	if !rejoin && o.plan == "" && o.releaseApproval == "" && o.activationApproval == "" &&
		o.owner == "" && o.agent == "" && o.generation == "" && o.digest == "" &&
		o.activation == "" && o.history == "" && o.genesis == "" && len(o.seeds) == 0 && len(o.watchers) == 0 && o.clockError == 0 {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(o.generation, 10, 63)
	r := &appclient.ReaderConfig{Pin: release.Pin{Network: cfg.Network, Generation: n}}
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != o.generation ||
		!readerDigest(o.owner, &r.Pin.Owner) || !records.ValidIssuer(r.Pin.Owner[:]) ||
		!readerDigest(o.agent, &r.Pin.Agent) || !readerDigest(o.digest, &r.Pin.Digest) ||
		!readerDigest(o.activation, &r.Activation) || r.Pin.Digest == r.Activation ||
		o.plan == "" || o.releaseApproval == "" || rejoin == (o.activationApproval != "") {
		return nil, errReader
	}
	r.Seeds, err = readerSeeds(cfg, o.seeds, o.clockError != 0)
	if err != nil {
		return nil, err
	}
	if o.history != "" || o.genesis != "" {
		if o.history == "" || !readerDigest(o.genesis, &r.Genesis) {
			return nil, errReader
		}
		r.History, err = readerHistory(ctx, o.history, n)
		if err != nil {
			return nil, err
		}
	}
	raw, err := readerFile(ctx, o.plan, manifest.MaxBytes)
	if err != nil {
		return nil, err
	}
	r.Plan, err = manifest.ParseYAML(raw)
	if err != nil || r.Plan.Network.Alias != cfg.Network || !r.Plan.PaperProfile() {
		return nil, errReader
	}
	approval := func(path string, limit int) ([]byte, error) {
		text, err := readerFile(ctx, path, 2*limit+1)
		if err != nil {
			return nil, err
		}
		raw, err := identity.DecodeApproval(text)
		if err != nil || len(raw) > limit {
			return nil, errReader
		}
		return raw, nil
	}
	r.ReleaseApproval, err = approval(o.releaseApproval, release.MaxEnvelope)
	if err != nil {
		return nil, err
	}
	if rejoin {
		p := &storage.RejoinPin{Deployment: o.rejoinDeployment, Activation: r.Activation, Skew: o.clockError}
		if p.Skew <= 0 || !readerDigest(o.rejoinSelection, &p.Selection) || len(p.Deployment) != 36 ||
			!strings.HasPrefix(p.Deployment, "dep-") || strings.Trim(p.Deployment[4:], "0123456789abcdef") != "" {
			return nil, errReader
		}
		p.Release, err = release.Verify(ctx, r.Plan, r.Pin, r.ReleaseApproval, time.Now())
		if err != nil {
			return nil, errReader
		}
		r.Rejoin = p
		return r, nil
	}
	r.ActivationApproval, err = approval(o.activationApproval, routing.MaxEnvelope)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (o readerOptions) open(ctx context.Context, h *p2p.Host, db *storage.Store, cfg appclient.ReaderConfig) (*appclient.Reader, error) {
	if o.clockError != 0 {
		return appclient.OpenReaderWithSkew(ctx, h, db, cfg, o.clockError)
	}
	return appclient.OpenReader(ctx, h, db, cfg)
}
