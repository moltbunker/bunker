//go:build darwin || linux

// Package checker runs a local, outbound-only witness. Its peer identity is
// independent of its short-lived EVM voting key and the gas-paying relay.
package checker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"bunker.local/node/internal/chain/base"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/profile"
	"bunker.local/node/internal/wasmapp"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
	"golang.org/x/sys/unix"
)

var errProbe = errors.New("invalid or unavailable local service check")

// Serve accepts only trusted local input, one job at a time. The scheduler
// supplies the eligible hour and assignment. The contract enforces both.
// Without a custom decision rule, the verified observation is the vote.
func Serve(ctx context.Context, dir string, index int, in io.Reader, out io.Writer, decide func(int, string) string) error {
	return ServeScheduled(ctx, dir, index, in, out, Schedule{Observations: 1}, decide)
}

// ServeScheduled keeps the original line protocol for single observations.
// The local scheduler still supplies the hour and provider payout addresses.
func ServeScheduled(ctx context.Context, dir string, index int, in io.Reader, out io.Writer, schedule Schedule, decide func(int, string) string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := os.Lstat(dir); dir == "" || index < 0 || index >= 3 || !schedule.valid() || !errors.Is(err, os.ErrNotExist) {
		return errProbe
	}
	p, err := profile.Open(dir)
	if err != nil {
		return err
	}
	defer p.Close()
	id, err := peer.LoadOrCreate(p.Dir())
	if err != nil {
		return err
	}
	defer id.Close()
	key, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return errProbe
	}
	defer key.Zero()
	h := sha3.NewLegacyKeccak256()
	h.Write(key.PubKey().SerializeUncompressed()[1:])
	if _, err = fmt.Fprintf(out, "%x 0x%x\n", id.Public(), h.Sum(nil)[12:]); err != nil {
		return errProbe
	}
	if pipe, ok := in.(*io.PipeReader); ok {
		stop := context.AfterFunc(ctx, func() { _ = pipe.CloseWithError(ctx.Err()) })
		defer stop()
	}
	scan := bufio.NewScanner(jobInput{ctx, in})
	scan.Buffer(make([]byte, 4096), 32<<10)
	encoder := json.NewEncoder(out)
	var pinned string
	votes := make(history)
	for scan.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var req Request
		dec := json.NewDecoder(bytes.NewReader(scan.Bytes()))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || pinned != "" && req.Escrow != pinned {
			return errProbe
		}
		pinned = req.Escrow
		decision, err := votes.begin(req)
		if err != nil {
			return errProbe
		}
		report, err := observe(ctx, id, index, req, schedule)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return errProbe
		}
		digests, err := decision.review(req, &report, decide)
		if err != nil {
			return errProbe
		}
		for slot, digest := range digests {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if digest == nil {
				continue
			}
			sig := ecdsa.SignCompact(key, digest, false)
			if sig[0] != 27 && sig[0] != 28 {
				return errProbe
			}
			report.Signatures[slot] = "0x" + hex.EncodeToString(append(sig[1:], sig[0]))
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		votes[req.Agent] = decision
		if encoder.Encode(report) != nil {
			return errProbe
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return scan.Err()
}

// An idle controller need not close the job pipe before the checker can
// honor shutdown and discard its in-memory voting key.
type jobInput struct {
	ctx context.Context
	io.Reader
}

func (in jobInput) Read(p []byte) (int, error) {
	if file, ok := in.Reader.(*os.File); ok {
		poll := []unix.PollFd{{Fd: int32(file.Fd()), Events: unix.POLLIN}}
		for in.ctx.Err() == nil {
			n, err := unix.Poll(poll, 200)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return 0, err
			}
			if n != 0 {
				break
			}
		}
	}
	if err := in.ctx.Err(); err != nil {
		return 0, err
	}
	return in.Reader.Read(p)
}

func pin(text string) (key [32]byte, ok bool) {
	if len(text) != 64 {
		return key, false
	}
	_, err := hex.Decode(key[:], []byte(text))
	return key, err == nil && key != [32]byte{} && hex.EncodeToString(key[:]) == text
}

func observe(parent context.Context, id *peer.Identity, index int, req Request, schedule Schedule) (Report, error) {
	var zero Report
	owner, ownerOK := pin(req.Owner)
	release, releaseOK := pin(req.Release)
	if !ownerOK || !releaseOK || req.Hour == nil || len(req.Providers) != 3 {
		return zero, errProbe
	}
	signed, err := hex.DecodeString(req.Signed)
	if err != nil {
		return zero, errProbe
	}
	now := time.Now()
	r, err := wasmapp.VerifyRelease(signed, owner, release, now)
	if err != nil || hex.EncodeToString(r.Agent[:]) != req.Agent {
		return zero, errProbe
	}
	approval, err := hex.DecodeString(req.Approval)
	activation, actErr := r.Activation(now)
	digest := sha256.Sum256(activation)
	if err != nil || actErr != nil || r.VerifyActivation(approval, digest, now) != nil {
		return zero, errProbe
	}
	cfg := p2p.Config{Enabled: true, Network: "wasm", OutboundOnly: true, Reach: loopback.Network}
	seen := make(map[string]bool)
	for i, endpoint := range r.Endpoints {
		ip, _, ok := strings.Cut(strings.TrimPrefix(endpoint, "/ip4/"), "/tcp/")
		addr, err := netip.ParseAddr(ip)
		if !ok || err != nil || !addr.IsPrivate() || seen[req.Providers[i]] {
			return zero, errProbe
		}
		seen[req.Providers[i]] = true
		if _, err := base.AttestationDigest(req.Escrow, "0x"+req.Agent, i, *req.Hour, req.Providers[i], "0x"+req.Release); err != nil {
			return zero, errProbe
		}
		cfg.Invited = append(cfg.Invited, r.Providers[i][:])
	}
	deadline := now.Add(schedule.budget())
	if expiry := time.Unix(r.Expires, 0); expiry.Before(deadline) {
		deadline = expiry
	}
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	reader, err := p2p.Start(ctx, id, cfg)
	if err != nil {
		return zero, errProbe
	}
	defer reader.Close()
	report := Report{Peer: hex.EncodeToString(id.Public()), Agent: req.Agent, Release: req.Release}
	query := p2p.WasmRequest{Release: release, Activation: digest, Approval: approval, Route: r.Routes[0], Input: r.Probe}
	err = schedule.collect(ctx, index, &report, func(probe context.Context, slot int) ([32]byte, bool) {
		return verifiedReply(probe, reader, r, slot, query)
	})
	if err != nil || time.Now().Unix() >= r.Expires {
		return zero, errProbe
	}
	for slot, exchange := range report.Exchanges {
		if exchange == "" {
			continue
		}
		// Different challenges yield unique exchanges. Honest witnesses agree on
		// the same release, slot, hour and result without sharing those challenges.
		report.Observed[slot] = observation(req, slot, r.Providers[slot], query.Route, r.Expected)
	}
	return report, nil
}

func observation(req Request, slot int, peer [32]byte, route string, result [32]byte) string {
	text := fmt.Sprintf("bunker/hour/v1|%s|%s|%d|%d|%x|%s|%x", req.Agent, req.Release, *req.Hour, slot, peer, route, result)
	return fmt.Sprintf("0x%x", sha256.Sum256([]byte(text)))
}

func verifiedReply(ctx context.Context, reader *p2p.Host, r wasmapp.Release, slot int, query p2p.WasmRequest) ([32]byte, bool) {
	provider := r.Providers[slot]
	remote := p2p.Contact{PublicKey: provider[:], Addrs: []string{r.Endpoints[slot]}}
	for attempt := 0; attempt < 6 && ctx.Err() == nil; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return [32]byte{}, false
			case <-time.After(300 * time.Millisecond):
			}
		}
		claim, err := reader.FetchWasmReady(ctx, remote, query.Release)
		if err != nil {
			continue
		}
		lease, err := peer.WasmLease(claim, provider, query.Release, r.Component, r.Size, r.Issued, r.Expires, time.Now())
		if err != nil {
			return [32]byte{}, false
		}
		var exchange [32]byte
		reply, err := reader.QueryWasm(p2p.NoteExchange(ctx, &exchange), remote, query)
		if err == nil {
			return exchange, ctx.Err() == nil && time.Now().Unix() < lease && sha256.Sum256(reply) == r.Expected && exchange != [32]byte{}
		}
	}
	return [32]byte{}, false
}
