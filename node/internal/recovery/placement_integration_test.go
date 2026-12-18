//go:build integration && darwin

package recovery_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/identity/peer"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/recovery"
)

// The Rust owner subprocess signs the exact public placement. Go providers
// sign their own challenges over in-memory bytes. Durable storage and actual
// transfer are exercised separately by the backup service.
func TestRustBackupPlacement(t *testing.T) {
	bin, err := filepath.Abs("../../../target/debug/bunker-authority")
	if err != nil {
		t.Fatal(err)
	}
	privateDir := func() string {
		t.Helper()
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dir := privateDir()
	vault := filepath.Join(dir, "owner.vault")
	phrase := []byte(rand.Text() + "\n")
	defer clear(phrase)
	run := func(allow bool, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir, cmd.Env, cmd.WaitDelay = dir, []string{}, time.Second
		cmd.Stdin = bytes.NewReader(phrase)
		var logs bytes.Buffer
		cmd.Stderr = &logs
		out, err := cmd.Output()
		if ctx.Err() != nil {
			t.Fatal("authority deadline", ctx.Err())
		}
		if !allow {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 || logs.String() != "authority request denied\n" {
				t.Fatal("expected redacted refusal", args[0])
			}
			return nil
		}
		if err != nil || logs.Len() != 0 || !bytes.HasSuffix(out, []byte{'\n'}) || bytes.Contains(out, bytes.TrimSpace(phrase)) {
			t.Fatal("unexpected authority outcome", args[0])
		}
		decoded, err := identity.DecodeApproval(out)
		if err != nil {
			t.Fatal("malformed authority response", args[0])
		}
		return decoded
	}
	owner := run(true, "init", vault)
	if !records.ValidIssuer(owner) {
		t.Fatal("invalid owner pin")
	}
	var providers [2]*peer.Identity
	for i := range providers {
		id, err := peer.LoadOrCreate(privateDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := id.Close(); err != nil {
				t.Error(err)
			}
		})
		providers[i] = id
	}
	now := time.Now().Unix()
	p, raw := placementObject(t, policy.Key(owner), policy.Key(providers[0].Public()), policy.Key(providers[1].Public()), now-1)
	packet, err := p.Payload()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(packet)
	approve := func(pub policy.Key, network string, hash policy.Digest, data []byte) []string {
		return []string{"approve-backup", vault, hex.EncodeToString(pub[:]), network, hex.EncodeToString(hash[:]), hex.EncodeToString(data)}
	}
	args := approve(p.Owner, p.Network, digest, packet)
	signed := run(true, args...)
	a, err := p.Accept(signed, now)
	if err != nil || a.Digest() != digest || a.Placement() != p || records.Verify(signed, owner, packet) != nil {
		t.Fatal("Rust and Go disagree on backup approval", err)
	}
	if _, err := p.Accept(signed, p.Ends); err == nil {
		t.Fatal("used expired owner approval")
	}
	for i, id := range providers {
		hold, err := a.Hold(uint8(i + 2))
		if err != nil {
			t.Fatal(err)
		}
		var nonce policy.Digest
		rand.Read(nonce[:])
		if _, err := providers[1-i].SignBackup(hold, nonce, raw, now); err == nil {
			t.Fatal("signed another provider's hold")
		}
		sig, err := id.SignBackup(hold, nonce, raw, now)
		if err != nil || hold.VerifyReceipt(nonce, raw, sig, now, now) != nil {
			t.Fatal("provider receipt", err)
		}
		if _, err := p.Accept(sig, now); err == nil {
			t.Fatal("provider receipt conferred owner approval")
		}
	}
	run(false, approve(p.ProviderB, p.Network, digest, packet)...)
	run(false, approve(p.Owner, "other", digest, packet)...)
	swapped := p
	swapped.LeaseB, swapped.LeaseC = p.LeaseC, p.LeaseB
	changed, err := swapped.Payload()
	if err != nil {
		t.Fatal(err)
	}
	run(false, approve(p.Owner, p.Network, digest, changed)...)
	if _, err := swapped.Accept(signed, now); err == nil {
		t.Fatal("owner approval reused for changed leases")
	}
	for _, edit := range []func(*recovery.Placement){
		func(p *recovery.Placement) { p.ProviderB = p.ProviderC },
		func(p *recovery.Placement) { p.Requester = p.Owner },
		func(p *recovery.Placement) { p.LeaseB = p.LeaseC },
		func(p *recovery.Placement) { p.Domain = recovery.AuthorityDomain },
		func(p *recovery.Placement) { p.Size = recovery.MaxObject + 1 },
		func(p *recovery.Placement) { p.Ends = now },
	} {
		bad := p
		edit(&bad)
		malformed, err := records.Canonical(bad)
		if err != nil {
			t.Fatal(err)
		}
		run(false, approve(p.Owner, p.Network, sha256.Sum256(malformed), malformed)...)
	}
	if retry := run(true, args...); !bytes.Equal(signed, retry) {
		t.Fatal("exact placement retry changed the signature")
	}
}
