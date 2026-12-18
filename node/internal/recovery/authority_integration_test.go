//go:build integration && darwin

package recovery_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"bunker.local/node/internal/identity"
	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/recovery"
)

// Only the separate Rust authority opens its disposable vault. Go supplies
// the reviewed public record and checks the exact embedded COSE payload.
func TestRustRecoveryAuthority(t *testing.T) {
	bin, err := filepath.Abs("../../../target/debug/bunker-authority")
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	vault := filepath.Join(dir, "owner.vault")
	phrase := []byte(rand.Text() + "\n")
	defer clear(phrase)
	command := func(ctx context.Context, args ...string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir, cmd.Env, cmd.WaitDelay = dir, []string{}, time.Second
		return cmd
	}
	run := func(ok bool, args ...string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := command(ctx, args...)
		cmd.Stdin = bytes.NewReader(phrase)
		var logs bytes.Buffer
		cmd.Stderr = &logs
		out, err := cmd.Output()
		if ctx.Err() != nil {
			t.Fatal("authority deadline", ctx.Err())
		}
		if !ok {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || len(out) != 0 || logs.String() != "authority request denied\n" {
				t.Fatal("expected redacted refusal", args[0])
			}
			return nil
		}
		if err != nil || logs.Len() != 0 || !bytes.HasSuffix(out, []byte{'\n'}) ||
			bytes.Contains(out, bytes.TrimSpace(phrase)) || bytes.Contains(out, []byte(vault)) {
			t.Fatal("unexpected authority outcome", args[0])
		}
		raw, err := identity.DecodeApproval(out)
		if err != nil {
			t.Fatal("invalid authority output", args[0])
		}
		return raw
	}

	pub := run(true, "init", vault)
	if !records.ValidIssuer(pub) {
		t.Fatal("invalid owner pin")
	}
	role := func() policy.Key {
		t.Helper()
		key, secret, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		clear(secret)
		return policy.Key(key)
	}
	now := time.Now().Unix()
	a := recovery.Authority{
		Domain: recovery.AuthorityDomain, Version: 1, Network: "test-net",
		Owner: policy.Key(pub), Audience: role(), Signer: role(),
		Agent: policy.Digest{7}, Stream: policy.Digest{8}, Program: policy.Digest{9},
		Release: policy.Digest{10}, Schema: policy.Digest{11}, Head: policy.Digest{12},
		Generation: 1<<53 + 1, NotBefore: now - 1, Expires: now + 600,
	}
	for range 4 {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		a.Recipients = append(a.Recipients, [32]byte(key.PublicKey().Bytes()))
	}
	slices.SortFunc(a.Recipients, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	anchor := policy.Anchor{Network: a.Network, Owner: a.Owner, Audience: a.Audience, Head: a.Head, Generation: a.Generation}
	packet, err := a.Payload()
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(packet)
	approve := func(owner policy.Key, digest policy.Digest, raw []byte) []string {
		return []string{"approve-recovery", vault, hex.EncodeToString(owner[:]), a.Network, hex.EncodeToString(digest[:]), hex.EncodeToString(raw)}
	}
	args := approve(a.Owner, pin, packet)
	signed := run(true, args...)
	if err := records.Verify(signed, pub, packet); err != nil {
		t.Fatal("Go rejected the Rust COSE signature", err)
	}
	verified, err := recovery.Verify(anchor, pin, signed)
	if err != nil {
		t.Fatal("recovery authority verification", err)
	}
	if raw, err := verified.Payload(); err != nil || !bytes.Equal(raw, packet) {
		t.Fatal("changed approval fields")
	}
	if records.Verify(signed, a.Signer[:], packet) == nil {
		t.Fatal("checkpoint signer accepted as owner")
	}
	historical := a
	historical.HistoricalEvent = &policy.Digest{21}
	prior, err := historical.Payload()
	if err != nil {
		t.Fatal(err)
	}
	priorPin := sha256.Sum256(prior)
	historicalSig := run(true, approve(a.Owner, priorPin, prior)...)
	checked, err := recovery.Verify(anchor, priorPin, historicalSig)
	if err != nil || checked.HistoricalEvent == nil || *checked.HistoricalEvent != *historical.HistoricalEvent {
		t.Fatal("historical recovery approval", err)
	}
	wrong := anchor
	wrong.Audience = a.Signer
	if _, err := recovery.Verify(wrong, pin, signed); err == nil {
		t.Fatal("wrong audience accepted")
	}
	run(false, approve(a.Signer, pin, packet)...)
	for _, change := range []func(*recovery.Authority){
		func(r *recovery.Authority) { r.Signer = role() },
		func(r *recovery.Authority) { r.Expires++ },
	} {
		other := a
		change(&other)
		altered, err := other.Payload()
		if err != nil {
			t.Fatal(err)
		}
		otherPin := sha256.Sum256(altered)
		if _, err := recovery.Verify(anchor, otherPin, signed); err == nil || records.Verify(signed, pub, altered) == nil {
			t.Fatal("accepted changed checkpoint signer or expiry")
		}
		run(false, approve(a.Owner, pin, altered)...)
		run(false, approve(a.Owner, otherPin, packet)...)
	}
	// Match the digest even for invalid packets, exercising Rust's own
	// schema, key separation, lifetime and deterministic encoding checks.
	for _, change := range []func(*recovery.Authority){
		func(r *recovery.Authority) { r.Signer = r.Audience },
		func(r *recovery.Authority) { r.Expires = now },
		func(r *recovery.Authority) { r.Recipients = [][32]byte{r.Recipients[0], r.Recipients[0]} },
	} {
		other := a
		change(&other)
		malformed, err := records.Canonical(other)
		if err != nil {
			t.Fatal(err)
		}
		run(false, approve(a.Owner, sha256.Sum256(malformed), malformed)...)
	}
	for _, malformed := range [][]byte{packet[:len(packet)-1], append([]byte{0xb8, 16}, packet[1:]...)} {
		run(false, approve(a.Owner, sha256.Sum256(malformed), malformed)...)
	}
	tampered := bytes.Clone(signed)
	tampered[len(tampered)-1] ^= 1
	if _, err := recovery.Verify(anchor, pin, tampered); err == nil {
		t.Fatal("accepted damaged signature")
	}

	// Withhold stdin EOF, cancel the real process and reap it. A retry in
	// another process must still produce exactly the same authorization.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := command(ctx, args...)
	var out, logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &logs
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal("start cancellation test", err)
	}
	_, writeErr := stdin.Write(phrase)
	cancel()
	if err := cmd.Wait(); err == nil || writeErr != nil || ctx.Err() != context.Canceled ||
		cmd.ProcessState == nil || cmd.ProcessState.Exited() || out.Len() != 0 || logs.Len() != 0 {
		t.Fatal("interrupted approval produced an unexpected outcome")
	}
	if retry := run(true, args...); !bytes.Equal(retry, signed) {
		t.Fatal("retry after interrupted unlock changed approval")
	}
}
