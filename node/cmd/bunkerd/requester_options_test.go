package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/placement"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/storage"
	"github.com/spf13/cobra"
)

func TestDesktopLaunchRequiresRequester(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	cmd := runCommand()
	cmd.SetArgs([]string{"--profile", testDirectory(t), "--desktop-launch"})
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	if err := cmd.ExecuteContext(ctx); !errors.Is(err, errRequester) {
		t.Fatal("enabled desktop launch without a requester", err)
	}
}

func TestDesktopAvailabilityRequiresReaderOrStandby(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	cmd := runCommand()
	cmd.SetArgs([]string{"--profile", testDirectory(t), "--desktop-availability"})
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	if err := cmd.ExecuteContext(ctx); !errors.Is(err, errDesktopAvailability) {
		t.Fatal("enabled desktop availability without an enrolled source", err)
	}
}

func TestExpiredProposal(t *testing.T) {
	id, err := peer.LoadOrCreate(testDirectory(t))
	if err != nil {
		t.Fatal(err)
	}
	defer id.Close()
	now := time.Now().Truncate(time.Millisecond)
	key := [32]byte(id.Public())
	limits, worker, _ := runtime.PaperRequirements()
	slot := peer.LeaseSlot{
		Network: "research", Requester: key, Provider: key, Agent: [32]byte{1}, Release: [32]byte{2},
		Deployment: "dep-0123456789abcdef0123456789abcdef", Job: "job", ID: "lease", Slot: 1, Generation: 1,
		StartsMS: now.UnixMilli(), EndsMS: now.Add(time.Minute).UnixMilli(), Limits: limits, WorkerMemoryBytes: worker,
		StorageBytes: 4 << 20, TrafficBytesPerSecond: 1 << 20, Privacy: "public", Cancellation: peer.ReleaseRule,
	}
	o := peer.ResourceOffer{
		Network: slot.Network, Provider: key, Requester: key, Nonce: [32]byte{3},
		IssuedMS: slot.StartsMS, ExpiresMS: now.Add(time.Second).UnixMilli(),
		Terms:     peer.OfferTerms{Limits: limits, WorkerMemoryBytes: worker, RetentionSeconds: 28800},
		Interface: "moltbunker:runtime/agent@0.1.0", Role: "stateless", Privacy: "public", ProviderClass: "interruptible",
		Capacity: peer.OfferCapacity{MaxJobs: 2, MemoryBytes: 1 << 30, StorageBytes: 4 << 20, TrafficBytesPerSecond: 1 << 20},
	}
	offer, err := id.SignOffer(o)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := id.ProposeLease(slot, offer, o.Nonce, now)
	if err != nil {
		t.Fatal(err)
	}
	end := time.UnixMilli(o.ExpiresMS)
	if expiredProposal(slot, raw, end.Add(-time.Millisecond)) || !expiredProposal(slot, raw, end) {
		t.Fatal("wrong signed offer expiry boundary")
	}
	for _, cause := range []error{nil, context.Canceled, context.DeadlineExceeded, storage.ErrLeaseClock} {
		if got := recoveryError(cause, true, slot, raw, end); got != cause {
			t.Fatal("expired offer hid local outcome", cause, got)
		}
	}
	if recoveryError(errRequester, false, slot, raw, end) != errRequester ||
		recoveryError(p2p.ErrDenied, true, slot, raw, end) != placement.ErrOfferExpired {
		t.Fatal("retry authorization and expired refusal conflated")
	}
	raw[len(raw)-1] ^= 1
	if expiredProposal(slot, raw, end) {
		t.Fatal("classified a damaged proposal as expired")
	}
}

func parseRequester(ctx context.Context, cfg p2p.Config, args []string) (*requesterInput, error) {
	var opt requesterOptions
	c := &cobra.Command{}
	opt.flags(c)
	if err := c.ParseFlags(args); err != nil {
		return nil, err
	}
	return opt.load(ctx, cfg)
}

func requesterArgs(t *testing.T) (p2p.Config, []string, []ed25519.PublicKey) {
	t.Helper()
	cfg, flags := signedStageArgs(t, time.Now().Unix(), 2, nil)
	cfg.Listen = []string{"/ip4/127.0.0.1/tcp/4102"}
	keys := readerConfig(t).Invited
	cfg.Invited = keys[1:3]
	args := flags[:slices.Index(flags, "--stage-provider")]
	for i := 0; i < len(args); i += 2 {
		args[i] = strings.Replace(args[i], "--stage-", "--request-", 1)
	}
	args = append(args, "--request-deployment", "dep-0123456789abcdef0123456789abcdef", "--request-selection", strings.Repeat("cd", 32), "--request-second-at", readerTCP, "--request-third-at", readerQUIC)
	return cfg, args, keys
}

func TestRequesterOptions(t *testing.T) {
	ctx := t.Context()
	if in, err := parseRequester(ctx, p2p.Config{}, nil); err != nil || in != nil {
		t.Fatal("requester enabled by default")
	}
	cfg, args, keys := requesterArgs(t)
	in, err := parseRequester(ctx, cfg, args)
	if err != nil || in == nil {
		t.Fatal("valid selection rejected", err)
	}
	local := p2p.Contact{PublicKey: keys[0], Addrs: cfg.Listen}
	var members [3]routing.SelectionMember
	for i, c := range []p2p.Contact{local, in.contacts[1], in.contacts[2]} {
		m := &members[i]
		m.Slot.Network, m.Slot.Provider = cfg.Network, [32]byte(keys[i])
		m.Endpoint, err = p2p.ReadinessEndpoint(cfg.Network, c)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !in.matches(local, members[:]) {
		t.Fatal("matching listeners denied")
	}
	s := requesterSession{requesterInput: in}
	if !s.AllowsRecipient(keys[1], readerTCP) || !s.AllowsRecipient(keys[2], readerQUIC) ||
		s.AllowsRecipient(keys[1], readerQUIC) || s.AllowsRecipient(keys[2], "") ||
		s.AllowsRecipient(keys[0], readerTCP) {
		t.Fatal("public transfer ignored listener or peer identity")
	}

	for i := range members {
		changed := members
		changed[i].Endpoint[0] ^= 1
		if in.matches(local, changed[:]) {
			t.Fatal("listener change accepted", i)
		}
		changed = members
		changed[i].Slot.Provider = [32]byte(keys[(i+1)%3])
		if in.matches(local, changed[:]) {
			t.Fatal("peer change accepted", i)
		}
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if in, err := parseRequester(cancelled, cfg, args); in != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation", err)
	}
	deny := func(cfg p2p.Config, args []string) {
		t.Helper()
		if result, err := parseRequester(ctx, cfg, args); err == nil || result != nil {
			t.Fatal("accepted invalid requester")
		}
	}
	for _, change := range []func(*p2p.Config){
		func(c *p2p.Config) { c.Network = "other" },
		func(c *p2p.Config) { c.Listen = []string{readerTCP} },
		func(c *p2p.Config) { c.Listen = []string{"/ip4/127.0.0.1/tcp/0"} },
		func(c *p2p.Config) { c.Invited = keys[:1] },
		func(c *p2p.Config) { c.Invited = keys[:3] },
		func(c *p2p.Config) { c.Invited = append(slices.Clone(keys[:1]), keys[0]) },
		func(c *p2p.Config) { c.OutboundOnly = true },
		func(c *p2p.Config) { c.ProbeRelay = true },
	} {
		alt := cfg
		change(&alt)
		deny(alt, args)
	}
	for i := 0; i < len(args); i += 2 {
		deny(cfg, append(slices.Clone(args[:i]), args[i+2:]...))
		deny(cfg, append(slices.Clone(args), args[i:i+2]...))
	}
	for _, addr := range []string{readerTCP, "/ip4/127.0.0.1/tcp/0", "/ip4/0.0.0.0/tcp/4810", "/dns4/name/tcp/3000"} {
		deny(cfg, append(slices.Clone(args[:len(args)-1]), addr))
	}
}

func TestRequesterStandbyOptions(t *testing.T) {
	cfg, args, keys := requesterArgs(t)
	fixed := cfg
	cfg.Invited = keys[1:4]
	const tcp, quic = "/ip4/127.0.0.1/tcp/4103", "/ip4/127.0.0.1/udp/4104/quic-v1"
	const at, clock = "--request-standby-at", "--request-clock-error-ms"
	for text, want := range map[string]time.Duration{"1": time.Millisecond, "40": 40 * time.Millisecond, "7499": 7499 * time.Millisecond} {
		in, err := parseRequester(t.Context(), cfg, append(slices.Clone(args), at, tcp, clock, text))
		if err != nil || in == nil || in.skew != want || len(in.contacts) != 4 ||
			!slices.Equal(in.contacts[3].PublicKey, keys[3]) || !slices.Equal(in.contacts[3].Addrs, []string{tcp}) {
			t.Fatal("standby clock or destination changed", text, err)
		}
	}
	full := append(slices.Clone(args), at, tcp, at, quic, clock, "40")
	in, err := parseRequester(t.Context(), cfg, full)
	if err != nil || in == nil || len(in.contacts) != 4 {
		t.Fatal("valid standby rejected", err)
	}
	local := p2p.Contact{PublicKey: keys[0], Addrs: cfg.Listen}
	var members [4]routing.SelectionMember
	for i, addr := range [][]string{cfg.Listen, {readerTCP}, {readerQUIC}, {tcp, quic}} {
		m := &members[i]
		m.Slot.Network, m.Slot.Provider = cfg.Network, [32]byte(keys[i])
		m.Endpoint, err = p2p.ReadinessEndpoint(cfg.Network, p2p.Contact{PublicKey: keys[i], Addrs: addr})
		if err != nil {
			t.Fatal(err)
		}
	}
	if !in.matches(local, members[:]) || in.matches(local, members[:3]) {
		t.Fatal("requester accepted the wrong selection length")
	}
	session := requesterSession{requesterInput: in}
	if session.AllowsRecipient(keys[3], tcp) || session.AllowsRecipient(keys[3], quic) ||
		!session.AllowsRecipient(keys[1], readerTCP) || !session.AllowsRecipient(keys[2], readerQUIC) {
		t.Fatal("standby changed permitted artifact recipients")
	}
	changed := members
	changed[3].Endpoint[0] ^= 1
	if in.matches(local, changed[:]) {
		t.Fatal("substituted standby listener")
	}
	changed = members
	changed[3].Slot.Provider = members[1].Slot.Provider
	if in.matches(local, changed[:]) {
		t.Fatal("substituted standby identity")
	}
	deny := func(c p2p.Config, extra ...string) {
		t.Helper()
		if got, err := parseRequester(t.Context(), c, append(slices.Clone(args), extra...)); err == nil || got != nil {
			t.Fatal("invalid standby options accepted", extra)
		}
	}
	deny(cfg, at, tcp)
	deny(cfg, clock, "40")
	deny(fixed, clock, "40")
	deny(fixed, at, tcp, clock, "40")
	deny(cfg, at, tcp, clock, "40", clock, "40")
	deny(cfg, at, tcp, at, tcp, clock, "40")
	deny(cfg, at, tcp, at, quic, at, "/ip4/127.0.0.1/tcp/4110", clock, "40")
	for _, invalid := range []string{"", "0", "01", "+1", "-1", "1.5", " 40", "40ms", "7500", "14999", "15000", "86400000", "100000000"} {
		deny(cfg, at, tcp, clock, invalid)
	}
	for _, invalid := range []string{"", cfg.Listen[0], readerTCP, readerQUIC, "/ip4/127.0.0.1/tcp/0", "/dns4/name/tcp/4103", "/ip4/0.0.0.0/tcp/4103"} {
		deny(cfg, at, invalid, clock, "40")
	}
	for _, invited := range [][]ed25519.PublicKey{keys, {keys[1], keys[2], keys[1]}, {keys[1], keys[2], keys[2]}, {keys[1], keys[2], nil}} {
		bad := cfg
		bad.Invited = invited
		deny(bad, at, tcp, clock, "40")
	}
}

func TestHandoverIssueDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		const skew = 40 * time.Millisecond
		m := make([]routing.SelectionMember, 4)
		cut := start.Add(time.Second)
		m[0].Slot.EndsMS, m[3].Slot.StartsMS = cut.UnixMilli(), cut.UnixMilli()
		for i := 1; i < len(m); i++ {
			m[i].Slot.EndsMS = cut.Add(time.Second).UnixMilli()
		}
		s := requesterSession{requesterInput: &requesterInput{skew: skew}, members: m}
		boot, stop := context.WithDeadline(t.Context(), cut.Add(-skew))
		defer stop()
		fresh, cancel := s.issueContext(boot)
		defer cancel()
		caller, cancelCall := context.WithTimeout(boot, time.Millisecond)
		defer cancelCall()
		short, cancelShort := s.issueContext(caller)
		defer cancelShort()
		time.Sleep(time.Second - 2*skew - time.Millisecond)
		if !s.canIssue(time.Now()) || fresh.Err() != nil || !errors.Is(short.Err(), context.DeadlineExceeded) {
			t.Fatal("issue window ignored the earlier caller deadline or closed early")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if s.canIssue(time.Now()) || !errors.Is(fresh.Err(), context.DeadlineExceeded) ||
			boot.Err() != nil || !s.canIssue(start) {
			t.Fatal("fresh issuance and original schedule recovery need different deadlines")
		}
	})
}

func TestUsableStandby(t *testing.T) {
	const cut = int64(1_800_000_000_000)
	const skew = 40 * time.Millisecond
	var members [4]routing.SelectionMember
	members[0].Slot.EndsMS, members[3].Slot.StartsMS = cut, cut
	for i := 1; i < len(members); i++ {
		members[i].Slot.EndsMS = cut + 1000
	}
	s := requesterSession{requesterInput: &requesterInput{skew: skew}, members: members[:]}
	// A new reservation must leave room for both margins even when
	// the initial selection was made much earlier.
	for _, width := range []int64{-1, 0, 79, 80, 81} {
		if s.canIssue(time.UnixMilli(cut-width)) != (width > 80) {
			t.Fatal("wrong issue boundary after waiting", width)
		}
		for i := range 3 {
			m := members
			m[i].Slot.StartsMS = cut - width
			if usableStandby(m[:], skew) != (width > 80) {
				t.Fatal("wrong initial window", i, width)
			}
		}
	}
	if !s.canIssue(time.UnixMilli(cut-1000)) || s.canIssue(time.UnixMilli(cut-80)) {
		t.Fatal("earlier issue must remain distinguishable from a fresh reservation")
	}
	s.members = members[:3]
	if !s.canIssue(time.UnixMilli(cut - 80)) {
		t.Fatal("fixed placement inherited a standby margin")
	}
	if usableStandby(members[:], time.Nanosecond) || usableStandby(members[:], time.Millisecond+1) {
		t.Fatal("accepted a partial millisecond")
	}
	// All of B, C and D must leave room for the entire clock interval.
	// With 40 ms on each side, an 80 ms window has no eligible instant.
	for i := 1; i < len(members); i++ {
		for _, width := range []int64{-1, 0, 79, 80, 81} {
			m := members
			m[i].Slot.EndsMS = cut + width
			if usableStandby(m[:], skew) != (width > 80) {
				t.Fatal("wrong exclusive handover boundary", i, width)
			}
		}
	}
	if usableStandby(nil, skew) || usableStandby(members[:3], skew) || usableStandby(append(members[:], members[3]), skew) ||
		usableStandby(members[:], 0) || usableStandby(members[:], -time.Millisecond) {
		t.Fatal("invalid standby shape or clock bound")
	}
	// Deliberately oversize the window to exercise the bound independently
	// of the earlier lease and CLI checks.
	for i := 1; i < len(members); i++ {
		members[i].Slot.EndsMS = cut + (49 * time.Hour).Milliseconds()
	}
	if usableStandby(members[:], 24*time.Hour+time.Nanosecond) {
		t.Fatal("accepted out-of-range clock uncertainty")
	}
}
