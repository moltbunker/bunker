//go:build darwin || linux

package tor

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestOfflineSessionLifetime(t *testing.T) {
	if os.Getenv("BUNKER_TEST_TOR_OFFLINE") != "1" {
		t.Skip("set BUNKER_TEST_TOR_OFFLINE=1 to run the installed Tor binary without networking")
	}
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	ctx, stop := context.WithTimeout(t.Context(), 12*time.Second)
	defer stop()
	previous := ""
	for _, interrupted := range []bool{false, true} {
		parent, cancel := context.WithCancel(ctx)
		refused := errors.New("announcement refused")
		called := false
		err := Offline(parent, 49152, func(session context.Context, host string) error {
			called = true
			if !ValidHost(host) || host == previous {
				t.Fatal("invalid or reused onion identity")
			}
			previous = host
			if !interrupted {
				return refused
			}
			cancel()
			select {
			case <-session.Done():
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
		cancel()
		if !called || (!interrupted && err != refused) || (interrupted && err != nil) {
			t.Fatal("offline session did not finish as expected", err)
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Fatal("temporary Tor state survived session")
		}
	}
}
