package runtime

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestAppArmorProfile(t *testing.T) {
	text, err := AppArmorProfile("/opt/bunker/bin/bunkerd")
	if err != nil || !strings.Contains(text, "profile bunkerd /opt/bunker/bin/bunkerd flags=(unconfined) {\n  userns,\n}\n") ||
		strings.Count(text, "{") != 1 || strings.Count(text, ",\n") != 2 {
		t.Fatalf("profile %q %v", text, err)
	}
	// A path that would name more programs, or end the rule early, is refused.
	for _, bad := range []string{"", "bunkerd", "/opt/bunker/../bin/sh", "/opt/bunker/*", "/opt/{a,b}/bunkerd", "/opt/bunker/bunkerd ",
		"/opt/bunker/bunkerd flags=(complain)", "/opt/bunker/bunkerd,\n  capability", "/opt/bünker/bunkerd", "/opt//bunkerd", "/opt/bunker/", "/" + strings.Repeat("a", 512)} {
		if text, err := AppArmorProfile(bad); err == nil || text != "" {
			t.Fatalf("made a profile for %q", bad)
		}
	}
}

// What the system answers depends on the path of this test program, so the
// caller says which answer is right there.
func TestNativeLinuxNamespaceCheck(t *testing.T) {
	want := os.Getenv("BUNKER_EXPECT_NAMESPACES")
	if want == "" {
		t.Skip("set BUNKER_EXPECT_NAMESPACES to allowed or refused")
	}
	err := CheckNamespaces(t.Context())
	switch {
	case want == "allowed" && err != nil:
		t.Fatal("the system refused the node program its namespace", err)
	case want == "refused" && (!errors.Is(err, ErrNamespaces) || !errors.Is(err, ErrIsolation)):
		t.Fatal("expected a refusal, got", err)
	case want != "allowed" && want != "refused":
		t.Fatal("unknown expectation")
	}
	// A plain shell is not a delegated service.
	if os.Getenv("BUNKER_NATIVE_LINUX") != "1" && !errors.Is(CheckDelegation(), ErrDelegation) {
		t.Fatal("found delegation outside a service")
	}
	if os.Getenv("BUNKER_NATIVE_LINUX") == "1" && CheckDelegation() != nil {
		t.Fatal("no delegation inside the service")
	}
}
