//go:build darwin || linux

package peer

import (
	"math"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/records"
)

// WasmLeaseSeconds is the longest that one readiness record stands. A
// provider that keeps serving a longer run signs a new one before the last
// ends, and none reaches past the end of the run.
const WasmLeaseSeconds = 3600

// WasmLeaseEnd is the one end a record observed at that second may name.
func WasmLeaseEnd(observed, runEnd int64) int64 {
	if observed > runEnd-WasmLeaseSeconds {
		return runEnd
	}
	return observed + WasmLeaseSeconds
}

func (w wasmReady) valid(now int64) bool {
	return w.Domain == "bunker/wasm-ready" && w.Version == 1 && w.Network == "wasm" &&
		w.Release != [32]byte{} && w.Component != [32]byte{} && w.Size >= 8 && w.Size <= artifacts.MaxSize &&
		w.Observed > 0 && w.Observed <= now && now-w.Observed <= 120 &&
		w.Expires > now && w.Expires <= math.MaxInt64/1000 && w.Expires-w.Observed <= WasmLeaseSeconds
}

// SignWasmReady is limited to the public WASM service. Its caller must first
// check the stored bytes, invoke the signed probe and compare the reply.
// The record is a lease: it stands for an hour, or until the run ends.
func (id *Identity) SignWasmReady(release, component [32]byte, size uint32, observed, runEnd int64) ([]byte, error) {
	pub := id.Public()
	if !records.ValidIssuer(pub) {
		return nil, ErrWasmReady
	}
	w := wasmReady{
		Domain: "bunker/wasm-ready", Version: 1, Network: "wasm", Provider: [32]byte(pub),
		Release: release, Component: component, Size: size, Observed: observed, Expires: WasmLeaseEnd(observed, runEnd),
	}
	if !w.valid(time.Now().Unix()) {
		return nil, ErrWasmReady
	}
	payload, err := records.Canonical(w)
	if err != nil {
		return nil, ErrWasmReady
	}
	s := id.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.private == nil {
		return nil, ErrWasmReady
	}
	raw, err := records.Seal(s.private, payload)
	if err != nil || len(raw) > MaxWasmReadyBytes {
		return nil, ErrWasmReady
	}
	return raw, nil
}

// VerifyWasmReady checks an observation from the provider pinned for this
// slot. The signed claim does not establish independent ownership or uptime.
func VerifyWasmReady(signed []byte, provider, release, component [32]byte, size uint32, issued, expires int64, now time.Time) error {
	_, err := WasmLease(signed, provider, release, component, size, issued, expires, now)
	return err
}

// WasmLease checks a fresh readiness record for a run from issued to
// expires and returns the second its lease ends. A record that names any
// other end, such as one past the run, is refused.
func WasmLease(signed []byte, provider, release, component [32]byte, size uint32, issued, expires int64, now time.Time) (int64, error) {
	if len(signed) == 0 || len(signed) > MaxWasmReadyBytes {
		return 0, ErrWasmReady
	}
	w, err := records.OpenTyped[wasmReady](signed, provider[:])
	if err != nil || !w.valid(now.Unix()) || w.Provider != provider || w.Release != release ||
		w.Component != component || w.Size != size || w.Observed < issued || w.Expires != WasmLeaseEnd(w.Observed, expires) {
		return 0, ErrWasmReady
	}
	return w.Expires, nil
}
