package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
	"bunker.local/node/internal/runtime/paper"
	"github.com/spf13/cobra"
)

func parseResume(ctx context.Context, cfg p2p.Config, args []string) (*resumeInput, error) {
	c := &cobra.Command{}
	var o resumeOptions
	o.flags(c)
	if err := c.ParseFlags(args); err != nil {
		return nil, err
	}
	return o.load(ctx, cfg)
}

// Sign a synthetic generation above the JS safe integer range. These public
// commitments need no local build, lease, database, listener or enrollment.
func signedResumeArgs(t *testing.T, expires time.Time) (p2p.Config, []string) {
	t.Helper()
	return signedResumeSchedule(t, expires, time.Time{})
}

func signedResumeSchedule(t *testing.T, expires, cutover time.Time) (p2p.Config, []string) {
	t.Helper()
	const planFile = "../../../paper-index.yaml"
	raw, err := os.ReadFile(planFile)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := manifest.ParseYAML(raw)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := plan.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	decode := func(s string) [32]byte {
		t.Helper()
		out, err := hex.DecodeString(s)
		if err != nil || len(out) != 32 {
			t.Fatal("invalid fixture digest")
		}
		return [32]byte(out)
	}
	encode := func(d [32]byte) string { return hex.EncodeToString(d[:]) }
	canonical := func(in any) []byte {
		t.Helper()
		b, err := records.Canonical(in)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	dir := testDirectory(t)
	sign := func(name string, body []byte) string {
		t.Helper()
		envelope, err := records.Seal(key, body)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		readerWrite(t, path, hex.EncodeToString(envelope)+"\n")
		return path
	}
	pin := release.Pin{Network: "research", Owner: [32]byte(key.Public().(ed25519.PublicKey)),
		Agent: sha256.Sum256([]byte("disposable agent")), Generation: 1<<53 + 1}
	now := time.Now().Unix()
	start, end := now-120, now+600
	planDigest := sha256.Sum256(normalized)
	body := canonical(map[int]any{
		1: "bunker/public-release", 2: 1, 3: pin.Network, 4: pin.Owner, 5: pin.Agent, 6: pin.Generation,
		7: [32]byte{1}, 8: planDigest, 9: [32]byte{2}, 10: decode(paper.ComponentSHA256), 11: paper.ComponentBytes,
		12: [][32]byte{decode("8be9f5f16a0c1232495667e9983430b19cc3ea56b0b9172aa22f8f2ba8aac658"),
			decode("9b698ee10303e93f249a2de63aff4e33a7e95c1ed8eedb4823c7989f80648a26")},
		13: decode("65c9fd960ee021839410dd1ee57d3eb95ac871484fcb3bac636e61e27f77fd67"),
		14: decode("f9923512e57fc561b6c830cf74fdf3177b01416732f2532d6785f08e2108cc1e"),
		15: plan.Name, 16: plan.Network.Protocol, 17: plan.Network.PublicRoutes, 18: plan.Service.Limits,
		19: start, 20: end,
	})
	pin.Digest = sha256.Sum256(body)
	const deployment = "dep-0123456789abcdef0123456789abcdef"
	cfg := p2p.Config{Enabled: true, Network: pin.Network}
	var members []routing.Member
	var contacts []string
	version, count := 1, 3
	if !cutover.IsZero() {
		version, count = 2, 4
	}
	for i := 1; i <= count; i++ {
		public := decode(readerKey(byte(i)))
		c := p2p.Contact{PublicKey: public[:], Addrs: []string{fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", 3000+i)}}
		if i == 2 || version == 2 {
			c.Addrs = append(c.Addrs, fmt.Sprintf("/ip4/127.0.0.1/udp/%d/quic-v1", 4000+i))
		}
		if i == 2 {
			cfg.Listen = []string{c.Addrs[1], c.Addrs[0]}
		}
		for _, addr := range c.Addrs {
			contacts = append(contacts, "--resume-contact", encode(public)+"@"+addr)
		}
		endpoint, err := p2p.ReadinessEndpoint(cfg.Network, c)
		if err != nil {
			t.Fatal(err)
		}
		slot := peer.LeaseSlot{
			Network: pin.Network, Provider: public, Requester: decode(readerKey(1)), Agent: pin.Agent, Release: pin.Digest,
			Deployment: deployment, Job: fmt.Sprintf("job-%d", i), ID: fmt.Sprintf("lease-%d", i), Slot: uint32(i),
			Generation: pin.Generation, StartsMS: start * 1000, EndsMS: end * 1000, Limits: plan.Service.Limits,
			WorkerMemoryBytes: 512 << 20, StorageBytes: paper.ComponentBytes, TrafficBytesPerSecond: 1 << 20,
			Privacy: "public", Cancellation: peer.ReleaseRule,
		}
		if version == 2 && i == 1 {
			slot.EndsMS = cutover.UnixMilli()
		}
		if i == 4 {
			slot.Slot, slot.StartsMS = 1, cutover.UnixMilli()
		}
		members = append(members, routing.Member{Slot: slot, Endpoint: endpoint, Receipt: [32]byte{byte(i)}})
	}
	schedule := map[int]any{
		1: "bunker/paper-activation", 2: version, 3: pin.Network, 4: pin.Owner, 5: pin.Agent, 6: pin.Generation,
		7: pin.Digest, 8: planDigest, 9: deployment, 10: members, 11: start * 1000, 12: expires.UnixMilli(),
	}
	digest := sha256.Sum256(canonical(schedule))
	approval := canonical(map[int]any{1: "bunker/paper-launch-approval", 2: version, 3: schedule, 4: digest, 5: [32]byte{1}})
	args := []string{
		"--resume-worker-sha256", strings.Repeat("ab", 32), "--resume-validator-sha256", strings.Repeat("cd", 32),
		"--resume-plan", planFile, "--resume-owner", encode(pin.Owner), "--resume-agent", encode(pin.Agent),
		"--resume-generation", strconv.FormatUint(pin.Generation, 10), "--resume-release", encode(pin.Digest),
		"--resume-release-approval", sign("release", body), "--resume-activation", encode(digest),
		"--resume-activation-approval", sign("activation", approval),
	}
	return cfg, append(args, contacts...)
}

func TestResumeOptionsSignedContacts(t *testing.T) {
	if in, err := parseResume(t.Context(), p2p.Config{}, nil); in != nil || err != nil {
		t.Fatal("enabled without provider flags")
	}
	cfg, args := signedResumeArgs(t, time.Now().Add(5*time.Minute))
	for _, listen := range [][]string{cfg.Listen, {"/ip4/127.0.0.1/tcp/3003"}} {
		cfg.Listen = listen
		in, err := parseResume(t.Context(), cfg, args)
		if err != nil || in == nil || in.worker != args[1] || in.validator != args[3] ||
			in.release.Pin().Generation != 1<<53+1 || in.release.Pin() != in.grant.Release() ||
			len(in.listing.Contacts) != 3 || len(cfg.Invited) != 0 {
			t.Fatal("wrong provider binding", err)
		}
		for i, m := range in.grant.Members() {
			c := in.listing.Contacts[i]
			endpoint, err := p2p.ReadinessEndpoint(cfg.Network, c)
			if err != nil || endpoint != m.Endpoint || hex.EncodeToString(c.PublicKey) != readerKey(byte(i+1)) {
				t.Fatal("contact order or address set changed")
			}
		}
		for flag, envelope := range map[string][]byte{"--resume-release-approval": in.listing.Release, "--resume-activation-approval": in.listing.Activation} {
			raw, err := os.ReadFile(args[slices.Index(args, flag)+1])
			if err != nil || string(raw) != hex.EncodeToString(envelope)+"\n" {
				t.Fatal("listing changed a signed record")
			}
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if in, err := parseResume(canceled, cfg, args); in != nil || err != context.Canceled {
		t.Fatal("canceled load continued")
	}
}

func TestResumeOptionsFailClosed(t *testing.T) {
	cfg, args := signedResumeArgs(t, time.Now().Add(5*time.Minute))
	refuse := func(cfg p2p.Config, args []string) {
		t.Helper()
		if got, err := parseResume(t.Context(), cfg, args); err == nil || got != nil {
			t.Fatal("accepted invalid resume configuration")
		}
	}
	for i := 0; i < len(args); i += 2 {
		refuse(cfg, []string{args[i] + "="})
		refuse(cfg, args[i:i+2])
		refuse(cfg, slices.Delete(slices.Clone(args), i, i+2))
		refuse(cfg, append(slices.Clone(args), args[i:i+2]...))
	}
	for flag, bad := range map[string][]string{
		"--resume-worker-sha256":    {args[3], strings.Repeat("00", 32), strings.ToUpper(args[1])},
		"--resume-validator-sha256": {args[1], strings.Repeat("gg", 32), args[3][1:]},
		"--resume-owner":            {readerKey(4), strings.ToUpper(readerKey(9))},
		"--resume-agent":            {strings.Repeat("00", 32), strings.Repeat("ab", 32)},
		"--resume-generation":       {"0", "-1", "+1", "09007199254740993", "9007199254740992", "9223372036854775808"},
		"--resume-release":          {strings.Repeat("de", 32)}, "--resume-activation": {strings.Repeat("de", 32)},
		"--resume-plan": {"-", "missing"}, "--resume-contact": {"", readerKey(3) + "@/ip4/127.0.0.1/tcp/3001",
			readerKey(1) + "@/ip4/127.0.0.1/tcp/0", readerKey(1) + "@/ip4/0.0.0.0/tcp/3001", readerKey(1) + "@/ip4/127.0.0.1/tcp/3003"},
	} {
		for _, value := range bad {
			modified := slices.Clone(args)
			modified[slices.Index(args, flag)+1] = value
			refuse(cfg, modified)
		}
	}
	first := slices.Index(args, "--resume-contact") + 1
	for _, pair := range [][2]int{{first, first + 2}, {first + 4, first + 6}} {
		changed := slices.Clone(args)
		changed[pair[0]], changed[pair[1]] = changed[pair[1]], changed[pair[0]]
		refuse(cfg, changed)
	}
	for _, mutate := range []func(*p2p.Config){
		func(c *p2p.Config) { c.Enabled = false }, func(c *p2p.Config) { c.Network = "other" },
		func(c *p2p.Config) { c.OutboundOnly = true }, func(c *p2p.Config) { c.ProbeRelay = true },
		func(c *p2p.Config) { c.Listen = nil }, func(c *p2p.Config) { c.Listen = c.Listen[:1] },
		func(c *p2p.Config) { c.Listen = []string{"/ip4/127.0.0.1/tcp/3001"} },
		func(c *p2p.Config) { c.Listen = []string{"/ip4/0.0.0.0/tcp/3003"} },
	} {
		changed := cfg
		mutate(&changed)
		refuse(changed, args)
	}
	refuse(signedResumeArgs(t, time.Now().Add(-time.Minute)))
	for _, flag := range []string{"--resume-release-approval", "--resume-activation-approval"} {
		index := slices.Index(args, flag) + 1
		text, err := os.ReadFile(args[index])
		if err != nil {
			t.Fatal(err)
		}
		replaced := slices.Clone(args)
		replaced[index] = filepath.Join(testDirectory(t), "sensitive-marker")
		// Flip one bit of the final signature byte, retaining valid hex.
		altered, err := hex.DecodeString(strings.TrimSpace(string(text)))
		if err != nil {
			t.Fatal(err)
		}
		altered[len(altered)-1] ^= 1
		for _, bad := range []string{"aa", strings.ToUpper(string(text)), hex.EncodeToString(altered), strings.Repeat("ab", release.MaxEnvelope+1)} {
			readerWrite(t, replaced[index], bad)
			if in, err := parseResume(t.Context(), cfg, replaced); in != nil || err != errResumeProvider {
				t.Fatal("invalid approval accepted or input leaked")
			}
		}
	}
}

func signedHandoverResume(t *testing.T, cut time.Time) (p2p.Config, []string, *resumeInput) {
	t.Helper()
	cfg, args := signedResumeSchedule(t, time.Now().Add(5*time.Minute), cut)
	args = append(args, "--resume-clock-error-ms", "10")
	in, err := parseResume(t.Context(), cfg, args)
	if err != nil || in == nil || len(in.listing.Contacts) != 4 || in.grant.Uncertainty() != 10*time.Millisecond {
		t.Fatal("failed to restore handover", err)
	}
	digest := in.grant.Digest()
	if hex.EncodeToString(digest[:]) != args[slices.Index(args, "--resume-activation")+1] {
		t.Fatal("wrong activation pin")
	}
	return cfg, args, in
}

func rejectHandoverResume(t *testing.T, cfg p2p.Config, args []string) {
	t.Helper()
	if got, err := parseResume(t.Context(), cfg, args); got != nil || err == nil {
		t.Fatal("unexpected resume privileges")
	}
}

func TestResumeOptionsStandbySupply(t *testing.T) {
	cfg, args, base := signedHandoverResume(t, time.Now().Add(time.Minute))
	contacts := base.listing.Contacts
	withSupply := append(slices.Clone(args), "--resume-supply-standby", "lease-4")
	for _, i := range []int{1, 2} {
		cfg.Listen = contacts[i].Addrs
		cfg.Invited = []ed25519.PublicKey{contacts[0].PublicKey}
		rejectHandoverResume(t, cfg, withSupply)
		cfg.Invited = append(cfg.Invited, contacts[3].PublicKey)
		in, err := parseResume(t.Context(), cfg, args)
		if err != nil || in.supply || in.standby || len(in.sources) != 0 {
			t.Fatal("invitation alone enabled sharing", err)
		}
		in, err = parseResume(t.Context(), cfg, withSupply)
		if err != nil || !in.supply || in.standby || len(in.sources) != 0 {
			t.Fatal("signed supplier rejected", err)
		}
		rejectHandoverResume(t, cfg, append(slices.Clone(args), "--resume-supply-standby", "lease-2"))
		rejectHandoverResume(t, cfg, append(slices.Clone(withSupply), "--resume-supply-standby", "lease-4"))
		cfg.Listen = contacts[i].Addrs[:1]
		rejectHandoverResume(t, cfg, withSupply)
	}
	cfg.Listen = contacts[0].Addrs
	rejectHandoverResume(t, cfg, withSupply)
	cfg.Listen = contacts[3].Addrs
	rejectHandoverResume(t, cfg, withSupply)
}

func TestResumeOptionsStandbySources(t *testing.T) {
	cfg, args, base := signedHandoverResume(t, time.Now().Add(time.Minute))
	contacts := base.listing.Contacts
	cfg.Listen = contacts[3].Addrs
	// D may bind now, before it is permitted to serve. Signed directory
	// entries alone cannot invite anyone or authorize a fetch from A.
	for _, test := range []struct{ invites, want []int }{
		{nil, nil}, {[]int{0}, nil}, {[]int{2}, []int{2}}, {[]int{2, 0, 1}, []int{1, 2}},
	} {
		cfg.Invited = nil
		for _, i := range test.invites {
			cfg.Invited = append(cfg.Invited, contacts[i].PublicKey)
		}
		in, err := parseResume(t.Context(), cfg, args)
		if err != nil || !in.standby || in.supply || len(in.sources) != len(test.want) || in.grant.Check(in.grant.Members()[3], time.Now()) == nil {
			t.Fatal("wrong early standby privileges", err)
		}
		for j, i := range test.want {
			c := in.sources[j]
			// Source contact storage is independent of the published listing.
			clear(in.listing.Contacts[i].PublicKey)
			clear(in.listing.Contacts[i].Addrs)
			if !bytes.Equal(c.PublicKey, contacts[i].PublicKey) || !slices.Equal(c.Addrs, contacts[i].Addrs) {
				t.Fatal("source differs from pinned contact")
			}
		}
		for j, i := range test.invites {
			if !bytes.Equal(cfg.Invited[j], contacts[i].PublicKey) {
				t.Fatal("invitation changed")
			}
		}
	}
	rejectHandoverResume(t, cfg, append(slices.Clone(args), "--resume-requester-selection", readerKey(5)))
	cfg, args, base = signedHandoverResume(t, time.Now().Add(-time.Minute))
	cfg.Listen = base.listing.Contacts[3].Addrs
	in, err := parseResume(t.Context(), cfg, args)
	if err != nil || !in.standby || len(in.sources) != 0 || in.grant.Check(in.grant.Members()[3], time.Now()) != nil {
		t.Fatal("retained-only resume denied", err)
	}
}

func TestResumeOptionsHandoverRequester(t *testing.T) {
	for _, delta := range []time.Duration{time.Minute, -time.Minute} {
		cfg, args, base := signedHandoverResume(t, time.Now().Add(delta))
		contacts := base.listing.Contacts
		var selected [4]routing.SelectionMember
		for i, m := range base.grant.Members() {
			selected[i] = routing.SelectionMember{Slot: m.Slot, Endpoint: m.Endpoint}
		}
		pin, err := routing.SelectHandover(base.release, selected[0].Slot.Deployment, selected)
		if err != nil {
			t.Fatal(err)
		}
		hybrid := append(slices.Clone(args), "--resume-requester-selection", hex.EncodeToString(pin[:]))
		for _, c := range contacts[1:] {
			cfg.Listen = c.Addrs
			rejectHandoverResume(t, cfg, hybrid)
		}
		cfg.Listen = contacts[0].Addrs
		rejectHandoverResume(t, cfg, args)
		rejectHandoverResume(t, cfg, append(slices.Clone(args), "--resume-requester-selection", readerKey(6)))
		if delta < 0 {
			rejectHandoverResume(t, cfg, hybrid)
			continue
		}
		in, err := parseResume(t.Context(), cfg, hybrid)
		if err != nil || in.selection != pin || in.standby || in.supply || len(in.sources) != 0 {
			t.Fatal("requester's signed selection rejected", err)
		}
		cfg.Invited = []ed25519.PublicKey{contacts[3].PublicKey}
		rejectHandoverResume(t, cfg, append(hybrid, "--resume-supply-standby", "lease-4"))
	}
}

func TestResumeOptionsHandoverSeparation(t *testing.T) {
	cfg, args, _ := signedHandoverResume(t, time.Now().Add(time.Minute))
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := parseResume(stopped, cfg, args); got != nil || err != context.Canceled {
		t.Fatal("canceled resume proceeded", err)
	}
	noClock := args[:len(args)-2]
	rejectHandoverResume(t, cfg, noClock)
	for _, value := range []string{"", "0", "01", "+1", "-1", "1.5", "86400001", "9223372036854775808", "86400000"} {
		rejectHandoverResume(t, cfg, append(slices.Clone(noClock), "--resume-clock-error-ms", value))
	}
	if _, err := parseResume(t.Context(), cfg, append(slices.Clone(noClock), "--resume-clock-error-ms", "1")); err != nil {
		t.Fatal("one millisecond bound rejected", err)
	}
	rejectHandoverResume(t, cfg, append(slices.Clone(args), "--resume-clock-error-ms", "10"))
	legacy, old := signedResumeArgs(t, time.Now().Add(time.Minute))
	rejectHandoverResume(t, legacy, append(slices.Clone(old), "--resume-clock-error-ms", "1"))
	rejectHandoverResume(t, legacy, append(slices.Clone(old), "--resume-supply-standby", "lease-4"))
	rejectHandoverResume(t, legacy, []string{"--resume-clock-error-ms", "1"})
	rejectHandoverResume(t, legacy, []string{"--resume-supply-standby", "lease-4"})
	changed := slices.Clone(args)
	changed[slices.Index(args, "--resume-activation")+1] = readerKey(7)
	rejectHandoverResume(t, cfg, changed)
	first := slices.Index(args, "--resume-contact")
	for i := range 8 {
		index := first + 2*i
		rejectHandoverResume(t, cfg, slices.Delete(slices.Clone(args), index, index+2))
		changed = slices.Clone(args)
		changed[index+1] = strings.SplitN(changed[index+1], "@", 2)[0] + "@/ip4/127.0.0.1/tcp/4999"
		rejectHandoverResume(t, cfg, changed)
	}
	changed = slices.Clone(args)
	changed[first+1], changed[first+13] = changed[first+13], changed[first+1]
	rejectHandoverResume(t, cfg, changed)
	rejectHandoverResume(t, cfg, append(slices.Clone(args), "--resume-contact", args[first+1]))
}
