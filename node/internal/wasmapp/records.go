//go:build darwin || linux

package wasmapp

import (
	"bytes"
	"crypto/sha256"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/records"
)

const componentHeader = "\x00asm\x0d\x00\x01\x00"

var routeName = regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

// An endpoint is where one provider listens: on this computer, or at one
// named IPv4 address of another. Never a wildcard, another loopback
// address, multicast, link-local or broadcast, and never a name to look up.
func validEndpoint(addr string) bool {
	rest, ok := strings.CutPrefix(addr, "/ip4/")
	host, rest, cut := strings.Cut(rest, "/")
	if !ok || !cut || !validHost(host) {
		return false
	}
	port, ok := strings.CutPrefix(rest, "tcp/")
	if !ok {
		value, ok := strings.CutPrefix(rest, "udp/")
		if !ok {
			return false
		}
		port, ok = strings.CutSuffix(value, "/quic-v1")
		if !ok {
			return false
		}
	}
	if len(port) < 4 || len(port) > 5 {
		return false
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n >= 1024 && strconv.FormatUint(n, 10) == port
}

func validHost(host string) bool {
	if host == "127.0.0.1" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Is4() && a.String() == host && a.IsGlobalUnicast()
}

func (r Release) validArtifact() bool {
	limit := uint32(firstSize)
	if r.Version == 3 {
		limit = artifacts.MaxSize
	}
	return r.Size >= uint32(len(componentHeader)) && r.Size <= limit && r.Component != [32]byte{} &&
		(r.Version == 3) == (r.Memory != 0) && r.Memory <= MaxMemory && r.Memory%memoryPage == 0 &&
		len(r.Chunks) == artifacts.Pieces(r.Size) &&
		!slices.Contains(r.Chunks, [32]byte{}) && (len(r.Chunks) != 1 || r.Component == r.Chunks[0])
}

// Limits returns the guest memory and reply size this release grants.
func (r Release) Limits() (memory uint64, reply uint32) {
	if r.Version == 3 {
		return r.Memory, MaxReply
	}
	return firstMemory, firstReply
}

// SpareFor returns the alternate authorized for this one-based slot only.
func (r Release) SpareFor(slot uint64) (Spare, bool) {
	for _, s := range r.Spares {
		if s.Slot == slot {
			return s, true
		}
	}
	return Spare{}, false
}

func (r Release) validPlacement() bool {
	if len(r.Spares) == 0 && r.Version != 1 || len(r.Spares) > 0 && r.Version != 2 && r.Version != 3 || len(r.Spares) > len(r.Providers) {
		return false
	}
	keys := map[[32]byte]bool{r.Owner: true}
	endpoints := make(map[string]bool)
	add := func(key [32]byte, endpoint string) bool {
		if keys[key] || endpoints[endpoint] || !records.ValidIssuer(key[:]) || !validEndpoint(endpoint) {
			return false
		}
		keys[key], endpoints[endpoint] = true, true
		return true
	}
	for i, key := range r.Providers {
		if !add(key, r.Endpoints[i]) {
			return false
		}
	}
	var last uint64
	for _, s := range r.Spares {
		if s.Slot <= last || s.Slot > uint64(len(r.Providers)) || !add(s.Key, s.Endpoint) {
			return false
		}
		last = s.Slot
	}
	return true
}

// MaxRunSeconds is the longest run that one owner signature may cover: 366
// days. Inside it every provider stands on leases of an hour at most.
const MaxRunSeconds = 366 * 24 * 3600

// Payload encodes the exact body for independent owner review. In
// particular, an empty probe must still be a byte string, never null.
func (r Release) Payload(now time.Time) ([]byte, error) {
	if r.Domain != "bunker/wasm-release" || r.Network != "wasm" ||
		!records.ValidIssuer(r.Owner[:]) || r.Agent == [32]byte{} || r.Generation == 0 || r.Generation > math.MaxInt64 ||
		(r.Generation == 1) != (r.Previous == [32]byte{}) || !r.validArtifact() || r.Receipt == [32]byte{} ||
		len(r.Routes) < 1 || len(r.Routes) > 8 || r.Probe == nil || len(r.Probe) > 1024 || r.Expected == [32]byte{} ||
		r.Issued <= 0 || now.Unix() < r.Issued || now.Unix() >= r.Expires ||
		r.Expires > math.MaxInt64/1000 || r.Expires-r.Issued > MaxRunSeconds {
		return nil, ErrRecord
	}
	for i, route := range r.Routes {
		if !routeName.MatchString(route) || slices.Contains(r.Routes[:i], route) {
			return nil, ErrRecord
		}
	}
	if !r.validPlacement() {
		return nil, ErrRecord
	}
	body, err := records.Canonical(r)
	if err != nil || len(body) > 8000 {
		return nil, ErrRecord
	}
	return body, nil
}

// VerifyRelease requires independent pins for both owner and unsigned body.
// The caller advances its durable generation head before serving anything.
func VerifyRelease(signed []byte, owner, pin [32]byte, now time.Time) (Release, error) {
	if len(signed) == 0 || len(signed) > MaxReleaseBytes || pin == [32]byte{} {
		return Release{}, ErrRecord
	}
	r, err := records.OpenTyped[Release](signed, owner[:])
	if err != nil || r.Owner != owner {
		return Release{}, ErrRecord
	}
	body, err := r.Payload(now)
	if err != nil || sha256.Sum256(body) != pin {
		return Release{}, ErrRecord
	}
	return r, nil
}

// CheckContent verifies the entire portable artifact and every committed
// chunk. Only the isolated worker can validate the application interface.
func (r Release) CheckContent(data []byte) error {
	if !r.validArtifact() || len(data) != int(r.Size) || !bytes.HasPrefix(data, []byte(componentHeader)) || sha256.Sum256(data) != r.Component {
		return ErrRecord
	}
	piece := artifacts.PieceSize(r.Size)
	for i, pin := range r.Chunks {
		offset := i * piece
		if sha256.Sum256(data[offset:min(offset+piece, len(data))]) != pin {
			return ErrRecord
		}
	}
	return nil
}

func (r Release) activationBody(digest [32]byte) ([]byte, error) {
	return records.Canonical(activationRecord{
		Domain: "bunker/wasm-activation", Version: 1, Network: r.Network, Owner: r.Owner, Agent: r.Agent,
		Generation: r.Generation, Release: digest, Issued: r.Issued, Expires: r.Expires,
	})
}

// Activation constructs the unique unsigned schedule for a live release.
// Its digest alone has no authority to open a service.
func (r Release) Activation(now time.Time) ([]byte, error) {
	body, err := r.Payload(now)
	if err != nil {
		return nil, err
	}
	return r.activationBody(sha256.Sum256(body))
}

// VerifyActivation binds serving to the approved release and its exact
// interval. The caller must separately authenticate that release.
func (r Release) VerifyActivation(signed []byte, expected [32]byte, now time.Time) error {
	if len(signed) == 0 || len(signed) > MaxActivationBytes || expected == [32]byte{} {
		return ErrRecord
	}
	body, err := r.Activation(now)
	if err != nil || sha256.Sum256(body) != expected || records.Verify(signed, r.Owner[:], body) != nil {
		return ErrRecord
	}
	return nil
}

// Prepare checks one fresh signed proof for each slot, in deployment order.
// The Rust authority repeats these checks before signing the activation.
func (r Release) Prepare(signed []byte, proofs [3][]byte, now time.Time) ([]byte, [32]byte, error) {
	body, err := r.Payload(now)
	if err != nil || len(signed) == 0 || len(signed) > MaxReleaseBytes || records.Verify(signed, r.Owner[:], body) != nil {
		return nil, [32]byte{}, ErrRecord
	}
	digest := sha256.Sum256(body)
	for i, proof := range proofs {
		if peer.VerifyWasmReady(proof, r.Providers[i], digest, r.Component, r.Size, r.Issued, r.Expires, now) != nil {
			return nil, [32]byte{}, ErrRecord
		}
	}
	activation, err := r.activationBody(digest)
	if err != nil {
		return nil, [32]byte{}, ErrRecord
	}
	packet, err := records.Canonical(launchEvidence{Release: signed, Ready: proofs})
	if err != nil || len(packet) > MaxEvidenceBytes {
		return nil, [32]byte{}, ErrRecord
	}
	return packet, sha256.Sum256(activation), nil
}

// VerifyEvidence binds a returned readiness packet and activation digest to
// this exact approved release and its three signed provider slots.
func (r Release) VerifyEvidence(signed, packet []byte, activation [32]byte, now time.Time) error {
	if len(packet) == 0 || len(packet) > MaxEvidenceBytes {
		return ErrRecord
	}
	evidence, err := records.DecodeUnsigned[launchEvidence](packet)
	if err != nil || !bytes.Equal(evidence.Release, signed) {
		return ErrRecord
	}
	want, digest, err := r.Prepare(signed, evidence.Ready, now)
	if err != nil || digest != activation || !bytes.Equal(want, packet) {
		return ErrRecord
	}
	return nil
}
