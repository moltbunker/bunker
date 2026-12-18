package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"bunker.local/node/internal/appclient"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/routing"
)

const (
	readerTCP  = "/ip4/127.0.0.1/tcp/4100"
	readerQUIC = "/ip4/127.0.0.1/udp/4101/quic-v1"
)

func readerKey(n byte) string {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

func readerConfig(t *testing.T) p2p.Config {
	t.Helper()
	cfg, err := (peerOptions{network: "research", listen: []string{"/ip4/127.0.0.1/tcp/0"},
		invites: []string{readerKey(1), readerKey(2), readerKey(3), readerKey(4)}}).config()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func readerWrite(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// These hex inputs exercise decoding only. They are deliberately not signed
// approvals and must not grant access to the reader.
func readerArgs(t *testing.T) []string {
	t.Helper()
	dir := testDirectory(t)
	releasePath, activationPath := filepath.Join(dir, "rel"), filepath.Join(dir, "act")
	readerWrite(t, releasePath, "fe01\n")
	readerWrite(t, activationPath, "23ab")
	return []string{
		"--reader-plan", "../../../paper-index.yaml",
		"--reader-release-approval", releasePath,
		"--reader-activation-approval", activationPath,
		"--reader-owner", readerKey(8),
		"--reader-agent", strings.Repeat("cd", 32),
		"--reader-generation", "9223372036854775807",
		"--reader-release", strings.Repeat("ef", 32),
		"--reader-activation", strings.Repeat("ab", 32),
		"--reader-seed", readerKey(2) + "@" + readerTCP,
	}
}

func parseReader(ctx context.Context, cfg p2p.Config, args []string) (*appclient.ReaderConfig, error) {
	c := &cobra.Command{}
	var options readerOptions
	options.flags(c)
	if err := c.ParseFlags(args); err != nil {
		return nil, err
	}
	return options.load(ctx, cfg)
}

func TestReaderOptIn(t *testing.T) {
	cfg := readerConfig(t)
	if input, err := parseReader(t.Context(), cfg, nil); input != nil || err != nil {
		t.Fatal("enabled without reader flags")
	}
	args := readerArgs(t)
	args = append(args, "--reader-seed", readerKey(1)+"@/ip4/127.0.0.1/tcp/4102",
		"--reader-seed", readerKey(2)+"@"+readerQUIC, "--reader-seed", readerKey(3)+"@/ip4/127.0.0.1/tcp/4103")
	input, err := parseReader(t.Context(), cfg, args)
	if err != nil || input == nil {
		t.Fatal(err)
	}
	if input.Genesis != [32]byte{} || input.History != nil || !input.Plan.PaperProfile() || input.Pin.Network != "research" ||
		input.Pin.Generation != math.MaxInt64 || hex.EncodeToString(input.Pin.Owner[:]) != readerKey(8) ||
		hex.EncodeToString(input.Pin.Agent[:]) != strings.Repeat("cd", 32) ||
		hex.EncodeToString(input.Pin.Digest[:]) != strings.Repeat("ef", 32) ||
		hex.EncodeToString(input.Activation[:]) != strings.Repeat("ab", 32) ||
		!bytes.Equal(input.ReleaseApproval, []byte{0xfe, 1}) || !bytes.Equal(input.ActivationApproval, []byte{0x23, 0xab}) {
		t.Fatal("lost public reader bindings")
	}
	if len(input.Seeds) != 3 || !slices.Equal(input.Seeds[0].Addrs, []string{readerTCP, readerQUIC}) ||
		!bytes.Equal(input.Seeds[0].PublicKey, cfg.Invited[1]) || !bytes.Equal(input.Seeds[1].PublicKey, cfg.Invited[0]) ||
		!bytes.Equal(input.Seeds[2].PublicKey, cfg.Invited[2]) {
		t.Fatal("seed order or grouping changed")
	}
}

func TestReaderRequiredFlags(t *testing.T) {
	cfg := readerConfig(t)
	args := readerArgs(t)
	bad := func(args []string) {
		t.Helper()
		if input, err := parseReader(t.Context(), cfg, args); err == nil || input != nil {
			t.Fatal("accepted invalid reader flags")
		}
	}
	for i := 0; i < len(args); i += 2 {
		bad([]string{args[i] + "="})
		bad(args[i : i+2])
		bad(slices.Delete(slices.Clone(args), i, i+2))
		bad(append(slices.Clone(args), args[i:i+2]...))
	}
	for flag, values := range map[string][]string{
		"--reader-generation": {"0", "-1", "+1", "01", " 1", "0x1", "1.0", "9223372036854775808", strings.Repeat("1", 20)},
		"--reader-owner":      {"01" + strings.Repeat("00", 31), strings.ToUpper(readerKey(8))},
		"--reader-agent":      {"12", strings.Repeat("ab", 33), strings.Repeat("AA", 32)},
		"--reader-release":    {strings.Repeat("00", 32), strings.Repeat("qq", 32)},
		"--reader-activation": {strings.Repeat("ef", 32), strings.Repeat("00", 32)},
		"--reader-plan":       {"-", strings.Repeat("a", unix.PathMax)},
	} {
		for _, value := range values {
			changed := slices.Clone(args)
			changed[slices.Index(args, flag)+1] = value
			bad(changed)
		}
	}
	cfg.Network = "other"
	bad(args)
	cfg = p2p.Config{}
	bad(args)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if input, err := parseReader(ctx, readerConfig(t), args); input != nil || err != context.Canceled {
		t.Fatal("canceled load continued")
	}
}

func TestReaderHandoverOptIn(t *testing.T) {
	cfg, args := readerConfig(t), readerArgs(t)
	const flag = "--reader-clock-error-ms"
	deny := func(call ...string) {
		t.Helper()
		if got, err := parseReader(t.Context(), cfg, call); got != nil || err == nil {
			t.Fatal("accepted invalid handover reader input")
		}
	}
	deny(flag, "1")
	for _, invalid := range []string{"", "0", "01", "-1", "+1", "1.1", "86400001", "18446744073709551615", "sensitive-marker"} {
		deny(append(slices.Clone(args), flag, invalid)...)
	}
	deny(append(slices.Clone(args), flag, "1", flag, "2")...)
	// A single invited seed is enough for a degraded reader.
	single, err := parseReader(t.Context(), cfg, append(slices.Clone(args), flag, "1"))
	if err != nil || single == nil || len(single.Seeds) != 1 {
		t.Fatal("rejected single invited seed", err)
	}
	args = append(args, "--reader-seed", readerKey(2)+"@"+readerQUIC)
	for _, n := range []byte{1, 3, 4} {
		port := strconv.Itoa(4200 + int(n))
		args = append(args, "--reader-seed", readerKey(n)+"@/ip4/127.0.0.1/tcp/"+port,
			"--reader-seed", readerKey(n)+"@/ip4/127.0.0.1/udp/"+port+"/quic-v1")
	}
	deny(args...)
	args = append(args, flag, "86400000")
	got, err := parseReader(t.Context(), cfg, args)
	if err != nil || got == nil || len(got.Seeds) != 4 {
		t.Fatal("lost fourth invited seed or valid bound", err)
	}
	for i, n := range []int{1, 0, 2, 3} {
		if len(got.Seeds[i].Addrs) != 2 || !bytes.Equal(got.Seeds[i].PublicKey, cfg.Invited[n]) {
			t.Fatal("seed order or grouping changed", i)
		}
	}
	deny(append(slices.Clone(args), "--reader-seed", readerKey(1)+"@"+readerQUIC)...)
	cfg.Invited = cfg.Invited[:3]
	deny(args...)
}

func TestReaderHistory(t *testing.T) {
	args, cfg := readerArgs(t), readerConfig(t)
	path, pin := filepath.Join(testDirectory(t), "history"), strings.Repeat("12", 32)
	args = append(args, "--reader-history", path, "--reader-genesis", pin)
	for _, test := range []struct {
		count, size int
		lf          string
	}{{1, 1, ""}, {2, 8, "\n"}, {3, 5, ""}, {release.MaxHistory, release.MaxEnvelope, "\n"}} {
		args[slices.Index(args, "--reader-generation")+1] = strconv.Itoa(test.count + 1)
		lines := make([]string, test.count)
		for i := range lines {
			lines[i] = hex.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, test.size))
		}
		readerWrite(t, path, strings.Join(lines, "\n")+test.lf)
		input, err := parseReader(t.Context(), cfg, args)
		if err != nil || input == nil || hex.EncodeToString(input.Genesis[:]) != pin || len(input.History) != test.count {
			t.Fatal("lost ancestry inputs", test.count, err)
		}
		for i, raw := range input.History {
			if hex.EncodeToString(raw) != lines[i] {
				t.Fatal("changed approval order or content", i)
			}
		}
	}
}

func TestReaderRejectsBadHistory(t *testing.T) {
	base, cfg := readerArgs(t), readerConfig(t)
	index := slices.Index(base, "--reader-generation") + 1
	base[index] = "3"
	path, pin := filepath.Join(testDirectory(t), "history"), strings.Repeat("ab", 32)
	readerWrite(t, path, "abcd\n9876")
	args := append(slices.Clone(base), "--reader-history", path, "--reader-genesis", pin)
	deny := func(args []string) {
		t.Helper()
		if got, err := parseReader(t.Context(), cfg, args); got != nil || err == nil {
			t.Fatal("accepted invalid ancestry inputs")
		}
	}
	for i := len(base); i < len(args); i += 2 {
		deny([]string{args[i] + "="})
		deny(args[i : i+2])
		deny(append(slices.Clone(base), args[i:i+2]...))
		deny(append(slices.Clone(args), args[i:i+2]...))
		changed := slices.Clone(args)
		changed[i+1] = ""
		deny(changed)
	}
	for _, generation := range []string{"1", "9223372036854775807"} {
		changed := slices.Clone(args)
		changed[index] = generation
		deny(changed)
	}
	for _, bad := range []string{strings.ToUpper(pin), strings.Repeat("00", 32), "12", strings.Repeat("q", 64)} {
		changed := slices.Clone(args)
		changed[len(changed)-1] = bad
		deny(changed)
	}
	tooMany := slices.Clone(args)
	tooMany[index] = strconv.Itoa(release.MaxHistory + 2)
	readerWrite(t, path, strings.Repeat("00\n", release.MaxHistory+1))
	deny(tooMany)
	for _, text := range []string{"", "\n", "aa", "aa\n", "aa\nbb\ncc", "\naa\nbb",
		"aa\n\nbb", "aa\nbb\n\n", "ab\ncd\r\n", "ab\r\ncd", "ab\n cd", "ab\nC0",
		"abc\n00", "00\ngg", "ab\ncd\x00", strings.Repeat("cd", release.MaxEnvelope+1) + "\n01",
		strings.Repeat("00", 2*release.MaxEnvelope+2)} {
		readerWrite(t, path, text)
		deny(args)
	}
}

func TestReaderRejectsAnyBadSeed(t *testing.T) {
	cfg := readerConfig(t)
	first, prefix := readerKey(1)+"@"+readerTCP, readerKey(2)+"@"
	for _, seeds := range [][]string{
		nil, {""}, {first, readerKey(2)}, {first, prefix}, {first, "@" + readerTCP},
		{first, strings.ToUpper(prefix) + readerTCP}, {first, readerKey(5) + "@" + readerQUIC},
		{first, prefix + "@" + readerQUIC}, {first, prefix + "/ip4/127.0.0.1/tcp/0"},
		{first, prefix + "/ip4/0.0.0.0/tcp/8888"}, {first, prefix + "/ip4/192.0.2.1/tcp/80"},
		{first, prefix + "/dns/localhost/tcp/1"}, {first, prefix + readerTCP + "/p2p/other"},
		{first, first}, {first, readerKey(1) + "@/ip4/127.0.0.1/tcp/1"},
		{first, prefix + readerQUIC, prefix + readerTCP, prefix + "/ip4/127.0.0.1/tcp/1"},
		{first, prefix + readerQUIC, readerKey(3) + "@/ip4/127.0.0.1/tcp/1", readerKey(4) + "@/ip4/127.0.0.1/tcp/2"},
	} {
		if got, err := readerSeeds(cfg, seeds, false); got != nil || err != errReader {
			t.Fatal("accepted invalid or uninvited seed")
		}
	}
}

func TestReaderFilePolicy(t *testing.T) {
	dir := filepath.Join(testDirectory(t), "inputs")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "file")
	readerWrite(t, path, "abcd")
	readerWrite(t, path+".empty", "")
	for _, err := range []error{os.Symlink(path, path+".link"), os.Symlink(dir, dir+".link"),
		unix.Mkfifo(path+".pipe", 0o600), os.Chmod(path, 0o400)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got, err := readerFile(t.Context(), path, 4); err != nil || string(got) != "abcd" {
		t.Fatal("rejected bounded read-only input")
	}
	for _, name := range []string{"", "-", dir, path + ".link", dir + ".link/file", path + ".pipe", path + ".empty",
		path + ".missing", path + "\x00"} {
		if got, err := readerFile(t.Context(), name, 4); got != nil || err != errReader {
			t.Fatal("accepted unsafe reader input or exposed path")
		}
	}
	if got, err := readerFile(t.Context(), path, 3); got != nil || err != errReader {
		t.Fatal("accepted oversized reader input")
	}
	if err := os.Link(path, path+".hard"); err != nil {
		t.Fatal(err)
	}
	if got, err := readerFile(t.Context(), path, 4); got != nil || err != errReader {
		t.Fatal("accepted multiply linked reader input")
	}
}

func TestReaderInputRefusal(t *testing.T) {
	args, cfg := readerArgs(t), readerConfig(t)
	for _, test := range []struct {
		flag string
		text string
	}{
		{"--reader-plan", "sensitive-marker"},
		{"--reader-release-approval", "AABB\n"},
		{"--reader-release-approval", strings.Repeat("ab", release.MaxEnvelope+1)},
		{"--reader-activation-approval", "43\n\n"},
		{"--reader-activation-approval", "a"},
		{"--reader-activation-approval", strings.Repeat("ab", routing.MaxEnvelope+1)},
	} {
		path := filepath.Join(testDirectory(t), "sensitive-marker")
		readerWrite(t, path, test.text)
		modified := slices.Clone(args)
		modified[slices.Index(args, test.flag)+1] = path
		if input, err := parseReader(t.Context(), cfg, modified); input != nil || err != errReader {
			t.Fatal("invalid input accepted or diagnostics escaped")
		}
	}
}

func TestReaderDaemonFailsClosed(t *testing.T) {
	dir := testDirectory(t)
	profile := filepath.Join(dir, "profile")
	expectRefusal(t, dir, "reader_unavailable", "--profile", profile, "--reader-plan=")
	expectRefusal(t, dir, "reader_unavailable", "--profile", profile, "--reader-agent", "sensitive-marker")
	args := append([]string{"--profile", profile, "--network", "research", "--listen", "/ip4/127.0.0.1/tcp/0",
		"--invite", readerKey(2)}, readerArgs(t)...)
	args[slices.Index(args, "--reader-generation")+1] = "2"
	history := filepath.Join(dir, "sensitive-marker")
	readerWrite(t, history, "sensitive-marker")
	expectRefusal(t, dir, "reader_unavailable", append(slices.Clone(args), "--reader-history", history,
		"--reader-genesis", strings.Repeat("12", 32))...)
	readerWrite(t, args[slices.Index(args, "--reader-release-approval")+1], "sensitive-marker")
	expectRefusal(t, dir, "reader_unavailable", args...)
	if _, err := os.Lstat(profile); !os.IsNotExist(err) {
		t.Fatal("opened profile before validating reader inputs")
	}
}
