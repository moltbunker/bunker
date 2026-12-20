//go:build integration && darwin && cgo

package runtime_test

import (
	"context"
	"testing"

	"bunker.local/node/internal/api"
	"bunker.local/node/internal/runtime"
	"bunker.local/node/internal/scheduler"
	"bunker.local/node/internal/storage"
)

func TestCompetingJobAndCLI(t *testing.T) {
	runtime.RunCompetingJobAndCLI(t, func(dir string, state *storage.Store, capacity *scheduler.Scheduler) func(context.Context) error {
		server, err := api.Start(api.Config{Dir: dir, State: state, Capacity: capacity})
		if err != nil {
			t.Fatal(err)
		}
		return server.Shutdown
	})
}
