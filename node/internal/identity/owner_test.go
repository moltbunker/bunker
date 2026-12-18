package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
)

func sample(t *testing.T) (manifest.Plan, [32]byte) {
	t.Helper()
	buf, err := os.ReadFile("../../../paper-index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := manifest.ParseYAML(buf)
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return p, sha256.Sum256(b)
}

func TestOwnerTrust(t *testing.T) {
	p, digest := sample(t)
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin := hex.EncodeToString(pub)
	owner, err := PinOwner(p.Network.Alias, pin)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	end := now.Add(time.Minute)
	// Synthetic owner test double. No production verifier holds a signing key.
	auth, err := records.SignPlan(sk, p.Network.Alias, digest, end)
	if err != nil {
		t.Fatal(err)
	}
	other, err := records.SignPlan(sk, "wrong", digest, end)
	clear(sk)
	if err != nil || records.VerifyPlan(other, pub, "wrong", digest, now) != nil {
		t.Fatal("invalid cross-network fixture", err)
	}
	if d, err := owner.VerifyPlan(t.Context(), p, auth, now); err != nil || d != digest {
		t.Fatal("failed to verify", err)
	}
	wrong, err := PinOwner("wrong", pin)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := wrong.VerifyPlan(t.Context(), p, other, now); !errors.Is(err, records.ErrAuthorization) || d != [32]byte{} {
		t.Fatal("matching signature and pin overrode the manifest network")
	}
	if !owner.Matches(p.Network.Alias, [32]byte(pub)) || owner.Matches("wrong", [32]byte(pub)) ||
		owner.Matches(p.Network.Alias, [32]byte{}) || (Owner{}).Matches("", [32]byte{}) {
		t.Fatal("owner matching failed")
	}
	for _, o := range []Owner{{}, wrong} {
		if _, err := o.VerifyPlan(t.Context(), p, auth, now); err == nil {
			t.Fatal("accepted unpinned or cross-network authorization")
		}
	}
	if _, err := owner.VerifyPlan(t.Context(), p, auth, end); !errors.Is(err, records.ErrExpired) {
		t.Fatal(err)
	}
	if _, err := owner.VerifyPlan(t.Context(), p, nil, now); err == nil {
		t.Fatal("missing authorization")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := owner.VerifyPlan(ctx, p, auth, now); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	p.Service.Limits.ReplyBytes++
	if _, err := owner.VerifyPlan(t.Context(), p, auth, now); err == nil {
		t.Fatal("widened plan")
	}
	for _, invalid := range []string{"", strings.Repeat("0", 64), strings.Repeat("F", 64), strings.Repeat("ab", 31)} {
		if _, err := PinOwner(p.Network.Alias, invalid); !errors.Is(err, ErrUnpinned) {
			t.Fatal("invalid pin")
		}
	}
	if _, err := PinOwner("a/b", pin); err == nil {
		t.Fatal("bad network")
	}
	for _, bad := range []string{"", "00\n\n", "FF", "010", "xyz", strings.Repeat("00", records.MaxRecordBytes+1)} {
		if _, err := DecodeApproval([]byte(bad)); err == nil {
			t.Fatal("bad text approval")
		}
	}
}
