//go:build darwin || linux

package checker

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestFreshLocalChecker(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	boot := func(ctx context.Context, name, input string, index int) (string, error) {
		var out bytes.Buffer
		err := Serve(ctx, filepath.Join(dir, name), index, strings.NewReader(input), &out, nil)
		return out.String(), err
	}
	hello := regexp.MustCompile("^[0-9a-f]{64} 0x[0-9a-f]{40}\n$")
	first, err := boot(t.Context(), "a", "", 0)
	if err != nil || !hello.MatchString(first) {
		t.Fatal("missing ephemeral identity", err)
	}
	if result, err := boot(t.Context(), "a", "", 0); err == nil || result != "" {
		t.Fatal("reused checker profile")
	}
	if result, err := boot(t.Context(), "b", "", 3); err == nil || result != "" {
		t.Fatal("accepted out-of-range position")
	}
	for i, bad := range []string{"{}\n", "null\n", "{\"unexpected\":1}\n", "{} {}\n", strings.Repeat("x", 32769)} {
		result, err := boot(t.Context(), string(rune('c'+i)), bad, 2)
		if err == nil || !hello.MatchString(result) || result == first {
			t.Fatal("bad request produced a vote or reused a key", i)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := boot(ctx, "cancel", "{}\n", 1); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled checker continued", err)
	}
}

func TestSlotHourEvidence(t *testing.T) {
	hour := uint32(0)
	req := Request{Agent: strings.Repeat("a", 64), Release: strings.Repeat("b", 64), Hour: &hour}
	provider, result := [32]byte{1}, [32]byte{2}
	vote := observation(req, 1, provider, "run", result)
	if !regexp.MustCompile("^0x[0-9a-f]{64}$").MatchString(vote) || vote != observation(req, 1, provider, "run", result) {
		t.Fatal("unstable evidence")
	}
	if vote == observation(req, 0, provider, "run", result) || vote == observation(req, 1, result, "run", provider) || vote == observation(req, 1, provider, "other", result) {
		t.Fatal("unbound evidence")
	}
	hour++
	if vote == observation(req, 1, provider, "run", result) {
		t.Fatal("reused previous hour")
	}
}
