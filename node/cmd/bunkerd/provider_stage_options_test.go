package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/runtime/paper"
	"github.com/spf13/cobra"
)

func parseStage(ctx context.Context, cfg p2p.Config, args []string) (*stageInput, error) {
	c := &cobra.Command{}
	var o stageOptions
	o.flags(c)
	if err := c.ParseFlags(args); err != nil {
		return nil, err
	}
	return o.load(ctx, cfg)
}

func stageValue(args []string, name, value string) []string {
	out := slices.Clone(args)
	out[slices.Index(out, "--stage-"+name)+1] = value
	return out
}

// Reuse the disposable signed release from resume tests, discarding the
// activation entirely. Re-sign a complete chain with a fresh genesis pin.
func signedStageArgs(t *testing.T, at int64, generation int, alter func(map[int]any)) (p2p.Config, []string) {
	t.Helper()
	cfg, args := signedResumeArgs(t, time.Unix(at+60, 0))
	cfg.Invited = readerConfig(t).Invited[:1]
	args = args[:slices.Index(args, "--resume-activation")]
	for i := 0; i < len(args); i += 2 {
		args[i] = strings.Replace(args[i], "--resume-", "--stage-", 1)
	}
	approval := args[slices.Index(args, "--stage-release-approval")+1]
	raw, err := resumeApproval(t.Context(), approval, release.MaxEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	body, err := records.OpenTyped[map[int]any](raw, key.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	var prior strings.Builder
	var digest [32]byte
	for i := 1; i <= generation; i++ {
		body[6], body[7] = i, digest
		// Expired ancestors remain valid historical records.
		body[19], body[20] = at-600, at-300
		if i == generation {
			body[19], body[20] = at-60, at+600
			if alter != nil {
				alter(body)
			}
		}
		payload, err := records.Canonical(body)
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := records.Seal(key, payload)
		if err != nil {
			t.Fatal(err)
		}
		digest = sha256.Sum256(payload)
		if i == 1 && generation > 1 {
			args = append(args, "--stage-genesis", hex.EncodeToString(digest[:]))
		}
		if i == generation {
			readerWrite(t, approval, hex.EncodeToString(envelope)+"\n")
		} else {
			prior.WriteString(hex.EncodeToString(envelope) + "\n")
		}
	}
	if generation > 1 {
		path := filepath.Join(testDirectory(t), "history")
		readerWrite(t, path, prior.String())
		args = append(args, "--stage-history", path)
	}
	args = stageValue(args, "generation", strconv.Itoa(generation))
	args = stageValue(args, "release", hex.EncodeToString(digest[:]))
	return cfg, append(args,
		"--stage-provider", readerKey(2), "--stage-deployment", "dep-0123456789abcdef0123456789abcdef",
		"--stage-job", "job-2", "--stage-lease", "lease-2", "--stage-slot", "2",
		"--stage-start-ms", strconv.FormatInt((at+30)*1000+1, 10), "--stage-end-ms", strconv.FormatInt((at+600)*1000, 10),
		"--stage-storage-bytes", strconv.Itoa(paper.ComponentBytes),
		"--stage-traffic-bytes-per-second", strconv.Itoa(paper.MaxExchangeBytes))
}

func TestStageOptionsRemoteSlot(t *testing.T) {
	if in, err := parseStage(t.Context(), p2p.Config{}, nil); in != nil || err != nil {
		t.Fatal("enabled staging by default")
	}
	at := time.Now().Unix()
	for _, generation := range []int{1, 3} {
		cfg, args := signedStageArgs(t, at, generation, nil)
		for _, listen := range [][]string{cfg.Listen, {"/ip4/127.0.0.1/tcp/0"},
			{readerTCP, "/ip4/127.0.0.1/udp/0/quic-v1"}, {"/ip4/127.0.0.1/udp/0/quic-v1", "/ip4/127.0.0.1/tcp/0"}} {
			cfg.Listen = listen
			in, err := parseStage(t.Context(), cfg, args)
			if err != nil || in == nil || in.worker != args[1] || in.validator != args[3] {
				t.Fatal("valid staging input rejected", err)
			}
			pin := in.release.Pin()
			limits, worker, _ := runtime.PaperRequirements()
			want := peer.LeaseSlot{
				Network: "research", Requester: [32]byte(cfg.Invited[0]), Agent: pin.Agent, Release: pin.Digest,
				Deployment: "dep-0123456789abcdef0123456789abcdef", Job: "job-2", ID: "lease-2", Slot: 2,
				Generation: uint64(generation), StartsMS: (at+30)*1000 + 1, EndsMS: (at + 600) * 1000,
				Limits: limits, WorkerMemoryBytes: worker, StorageBytes: paper.ComponentBytes,
				TrafficBytesPerSecond: paper.MaxExchangeBytes, Privacy: "public", Cancellation: peer.ReleaseRule,
			}
			if !readerDigest(readerKey(2), &want.Provider) || in.slot != want || pin.Generation != uint64(generation) {
				t.Fatal("wrong lease scope")
			}
			prior := in.history.Ancestors(pin)
			if len(prior) != generation-1 || generation > 1 && prior[len(prior)-1].Digest != in.release.Previous() {
				t.Fatal("wrong history")
			}
		}
		active := stageValue(stageValue(args, "slot", "3"), "start-ms", strconv.FormatInt((at-60)*1000, 10))
		if in, err := parseStage(t.Context(), cfg, active); err != nil || in == nil || in.slot.Slot != 3 {
			t.Fatal("live slot at signed boundary rejected", err)
		}
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if in, err := parseStage(canceled, cfg, args); in != nil || err != context.Canceled {
			t.Fatal("canceled load continued")
		}
	}
}

func TestStageOptionsCompactRelease(t *testing.T) {
	at := time.Now().Unix()
	digest := func(s string) [32]byte {
		t.Helper()
		var out [32]byte
		if !readerDigest(s, &out) {
			t.Fatal("invalid fixture digest")
		}
		return out
	}
	compact := digest(paper.CompactSHA256)
	chunks := [][32]byte{
		digest("0a84337ad315a706febc93ac9a1befab9c4d8b3ab6e40c00529d44b2343a8c03"),
		digest("e3ed3462c9bf1cf1008854d65250c319812155835408a32de986e1d8fe1e7f5a"),
	}
	cfg, args := signedStageArgs(t, at, 2, func(m map[int]any) {
		m[10], m[11], m[12] = compact, paper.CompactBytes, chunks
	})
	in, err := parseStage(t.Context(), cfg, args)
	if err != nil || in == nil || in.release.Component() != compact || in.slot.StorageBytes != paper.ComponentBytes {
		t.Fatal("approved compact release lost its storage floor", err)
	}
	if in, err := parseStage(t.Context(), cfg, stageValue(args, "storage-bytes", strconv.Itoa(paper.CompactBytes))); err != errStageProvider || in != nil {
		t.Fatal("smaller lease accepted")
	}
	// Each mixed tuple has a real owner signature.
	for _, field := range []int{10, 11, 12} {
		cfg, args := signedStageArgs(t, at, 2, func(m map[int]any) {
			original := m[field]
			m[10], m[11], m[12] = compact, paper.CompactBytes, chunks
			m[field] = original
		})
		if in, err := parseStage(t.Context(), cfg, args); err != errStageProvider || in != nil {
			t.Fatal("inconsistent signed component accepted", field)
		}
	}
}

func TestStageOptionsFailClosed(t *testing.T) {
	at := time.Now().Unix()
	cfg, args := signedStageArgs(t, at, 3, nil)
	refuse := func(cfg p2p.Config, args []string) {
		t.Helper()
		if got, err := parseStage(t.Context(), cfg, args); err == nil || got != nil {
			t.Fatal("invalid staging input accepted")
		}
	}
	for i := 0; i < len(args); i += 2 {
		refuse(cfg, []string{args[i] + "="})
		refuse(cfg, args[i:i+2])
		refuse(cfg, slices.Delete(slices.Clone(args), i, i+2))
		refuse(cfg, append(slices.Clone(args), args[i:i+2]...))
	}
	for flag, bad := range map[string][]string{
		"worker-sha256":    {args[3], strings.Repeat("00", 32), strings.ToUpper(args[1])},
		"validator-sha256": {args[1], "abc", strings.Repeat("gg", 32)},
		"owner":            {readerKey(4), strings.ToUpper(readerKey(9))}, "agent": {strings.Repeat("00", 32), readerKey(7)},
		"generation": {"0", "-1", "+3", "03", "2", "130", "9223372036854775808"},
		"release":    {readerKey(8)}, "plan": {"-", "missing"}, "release-approval": {"-", args[slices.Index(args, "--stage-history")+1]},
		"genesis": {readerKey(9), strings.Repeat("00", 32)}, "history": {"-", args[slices.Index(args, "--stage-release-approval")+1]},
		"provider":   {readerKey(9), readerKey(1), strings.ToUpper(readerKey(2)), "01" + strings.Repeat("00", 31)},
		"deployment": {"dep-abcdef", "dep-" + strings.Repeat("AB", 16)}, "job": {"../job", "job 2"}, "lease": {"_bad", strings.Repeat("a", 129)},
		"slot": {"1", "4", "02", "4294967298"}, "start-ms": {"0", "1", strconv.FormatInt((at-60)*1000-1, 10)},
		"end-ms":                   {"9223372036854775808", "0", strconv.FormatInt((at+600)*1000+1, 10)},
		"storage-bytes":            {"029083", "+29083", "29082", "1125899906842625"},
		"traffic-bytes-per-second": {"0", strconv.Itoa(paper.MaxExchangeBytes - 1), "1099511627777"},
	} {
		for _, value := range bad {
			refuse(cfg, stageValue(args, flag, value))
		}
	}
	refuse(cfg, stageValue(stageValue(args, "start-ms", strconv.FormatInt((at-30)*1000, 10)), "end-ms", strconv.FormatInt(at*1000, 10)))
	for _, mutate := range []func(*p2p.Config){
		func(c *p2p.Config) { c.Enabled = false }, func(c *p2p.Config) { c.Network = "other" },
		func(c *p2p.Config) { c.ProbeRelay = true }, func(c *p2p.Config) { c.OutboundOnly = true },
		func(c *p2p.Config) { c.Invited = nil }, func(c *p2p.Config) { c.Invited = readerConfig(t).Invited },
		func(c *p2p.Config) { c.Invited = []ed25519.PublicKey{{1}} },
		func(c *p2p.Config) {
			c.Invited = []ed25519.PublicKey{ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32)).Public().(ed25519.PublicKey)}
		},
		func(c *p2p.Config) { c.Listen = nil }, func(c *p2p.Config) { c.Listen = []string{"/ip4/0.0.0.0/tcp/0"} },
		func(c *p2p.Config) { c.Listen = []string{readerTCP, "/ip4/127.0.0.1/tcp/0"} },
		func(c *p2p.Config) { c.Listen = []string{"/ip4/127.0.0.1/tcp/0/p2p-circuit"} },
	} {
		changed := cfg
		mutate(&changed)
		refuse(changed, args)
	}
	i := slices.Index(args, "--stage-genesis")
	refuse(cfg, slices.Delete(slices.Clone(args), i, i+4))
	firstCfg, first := signedStageArgs(t, at, 1, nil)
	refuse(firstCfg, append(first, args[i:i+4]...))
}

func TestStageOptionsRejectSignedMismatches(t *testing.T) {
	at := time.Now().Unix()
	for _, alter := range []func(map[int]any){
		func(m map[int]any) { m[7] = [32]byte{1} },
		func(m map[int]any) { m[10] = [32]byte{1} },
		func(m map[int]any) { m[11] = paper.ComponentBytes - 1 },
		func(m map[int]any) { m[12] = [][32]byte{{1}, {2}} },
		func(m map[int]any) { m[19] = at + 10 },
		func(m map[int]any) { m[20] = at - 10 },
	} {
		cfg, args := signedStageArgs(t, at, 2, alter)
		if in, err := parseStage(t.Context(), cfg, args); in != nil || err != errStageProvider {
			t.Fatal("wrong signed release accepted or diagnostic leaked")
		}
	}
}

func TestStageOptionsRequireAuthenticChain(t *testing.T) {
	cfg, args := signedStageArgs(t, time.Now().Unix(), 3, nil)
	history, err := readerHistory(t.Context(), args[slices.Index(args, "--stage-history")+1], 3)
	if err != nil {
		t.Fatal(err)
	}
	head, err := resumeApproval(t.Context(), args[slices.Index(args, "--stage-release-approval")+1], release.MaxEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	invalid := func(raw []byte) string {
		changed := bytes.Clone(raw)
		changed[len(changed)-1] ^= 1
		return hex.EncodeToString(changed)
	}
	reject := func(flag, value string) {
		t.Helper()
		path := filepath.Join(testDirectory(t), "sensitive-marker")
		readerWrite(t, path, value)
		if in, err := parseStage(t.Context(), cfg, stageValue(args, flag, path)); in != nil || err != errStageProvider {
			t.Fatal("invalid chain accepted or diagnostic leaked")
		}
	}
	first, second := hex.EncodeToString(history[0]), hex.EncodeToString(history[1])
	reject("release-approval", invalid(head))
	reject("history", invalid(history[0])+"\n"+second)
	reject("history", first+"\n"+invalid(history[1]))
	reject("history", second+"\n"+first)
	reject("history", first+"\n"+first)
	reject("history", first+"\n\n"+second)
}
