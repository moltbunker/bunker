package api

import (
	"crypto/rand"
	"testing"

	"bunker.local/node/internal/rpc"
	v1 "bunker.local/node/internal/rpc/controlv1"
)

func TestWasmControlAccess(t *testing.T) {
	f := authSetup(t)
	var lifecycle secret
	rand.Read(lifecycle[:])
	f.server.keys["lifecycle"] = lifecycle
	release := wasmReleaseRequest(t)
	reader := &v1.WasmReaderRequest{
		Action: "prepare", Public: true, Owner: agentPin(1),
		Release: agentPin(2), SignedRelease: []byte{1},
	}
	for _, tc := range []struct {
		method  string
		request rpc.ControlRequest
	}{
		{v1.Control_PrepareWasmRelease_FullMethodName, release},
		{v1.Control_ReadWasm_FullMethodName, reader},
	} {
		for _, session := range []string{"normal", "reader", "provider"} {
			f.server.readerOnly = session == "reader"
			f.server.providerControlOnly = session == "provider"
			for _, role := range []string{"cli", "desktop", "lifecycle"} {
				release.Header, reader.Header = f.header(), f.header()
				f.sign(t, role, tc.method, tc.request)
				want := role == "cli" && (session == "reader" && tc.request == reader ||
					session == "normal" && tc.request == release)
				if _, err := f.server.authorize(f.ctx, tc.method, tc.request); (err == nil) != want {
					t.Fatalf("%s %s %s: %v", session, role, tc.method, err)
				}
				if _, err := f.server.authorize(f.ctx, tc.method, tc.request); err != denied {
					t.Fatal("proof reused", tc.method)
				}
			}
		}

		f.server.readerOnly, f.server.providerControlOnly = tc.request == reader, false
		release.Header, reader.Header = f.header(), f.header()
		f.sign(t, "cli", tc.method, tc.request)
		f.clock.Advance(challengeTTL)
		if _, err := f.server.authorize(f.ctx, tc.method, tc.request); err != denied {
			t.Fatal("execution budget extended the admission window", tc.method)
		}
	}

	f.server.readerOnly = true
	status := &v1.StatusRequest{Header: f.header()}
	f.sign(t, "cli", v1.Control_GetStatus_FullMethodName, status)
	if _, err := f.server.authorize(f.ctx, v1.Control_GetStatus_FullMethodName, status); err != denied {
		t.Fatal("reader exposed node status")
	}
}
