package buildinfo

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	for _, name := range []string{"bunker", "bunkerd"} {
		var out bytes.Buffer
		cmd := Command(name, "test")
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"version"})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		want := name + " " + Version + " " + runtime.GOOS + "/" + runtime.GOARCH + " " + runtime.Version()
		if got := strings.TrimSpace(out.String()); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
func TestUnknownCommand(t *testing.T) {
	cmd := Command("bunker", "test")
	cmd.SetArgs([]string{"not-a-command"})
	if err := cmd.Execute(); err == nil {
		t.Error("accepted an unknown command")
	}
}
