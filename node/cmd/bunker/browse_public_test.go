package main

import (
	"io"
	"strings"
	"testing"
)

func TestBrowsePublicOfflineTorRequiresExplicitConsent(t *testing.T) {
	for _, flags := range [][]string{
		{"--tor-offline=false"}, {"--tor-offline=1"}, {"--tor-offline", "--tor-offline"},
		{"--tor-offline", "--tor-target=127.0.0.1:8080"},
	} {
		if err := browsePublicCommand().ParseFlags(flags); err == nil {
			t.Fatal("accepted invalid offline mode flags")
		}
	}
	cmd := browsePublicCommand()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"--tor-offline", publicQueryArgs(t)[1]})
	if err := cmd.ExecuteContext(t.Context()); err == nil || !strings.Contains(err.Error(), "requires --public") {
		t.Fatal("offline registration must not waive permission for public queries")
	}
}
