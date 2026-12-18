//go:build darwin || linux

package routing

import (
	"strings"
	"testing"
)

func TestParsePinned(t *testing.T) {
	a, d := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	name := "bunker://" + a + "/paper-index"
	raw := name + "@" + d
	agent, digest, err := ParsePinned(raw)
	if err != nil || agent[0] != 0xab || agent[31] != 0xab || digest[0] != 0xcd || digest[31] != 0xcd {
		t.Fatal(err)
	}
	for _, bad := range []string{"", name, raw[:len(raw)-1], raw + "#x", strings.ToUpper(raw), strings.Replace(raw, a, strings.ToUpper(a), 1), strings.Replace(raw, d, strings.ToUpper(d), 1), raw + "?k=v", strings.Replace(raw, "@", "/", 1), strings.Replace(raw, a, strings.Repeat("0", 64), 1), strings.Replace(raw, d, strings.Repeat("0", 64), 1), strings.Replace(raw, d, strings.Repeat("gg", 32), 1)} {
		if agent, digest, err := ParsePinned(bad); err == nil || agent != [32]byte{} || digest != [32]byte{} {
			t.Fatal("partial or ambiguous URI")
		}
	}
}
