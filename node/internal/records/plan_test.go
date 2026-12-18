package records

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const network = "fixture-1"

var (
	epoch  = time.Unix(1_800_000_000, 0)
	expiry = epoch.Add(time.Second)
)

func syntheticOwner() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("bunker-v1-synthetic-owner"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func golden(t testing.TB) ([]byte, ed25519.PublicKey, [32]byte) {
	t.Helper()
	data, err := os.ReadFile("testdata/plan.hex")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	// Independent vector constructed with explicit CBOR bytes and Python
	// cryptography 46.0.5. The synthetic key is for interoperability tests only.
	expected, _ := hex.DecodeString("dec0d063bc517bb1dde4c69332eeeb5add944eb01beab2282b8706e490fb02a4")
	plan, err := Canonical(map[int]any{3: false, 1: "example", 2: uint64(1<<53 + 1)})
	if err != nil || hex.EncodeToString(plan) != "a301676578616d706c65021b002000000000000103f4" {
		t.Fatal("CBOR mismatch")
	}
	return raw, expected, sha256.Sum256(plan)
}

func TestSignedPlanVector(t *testing.T) {
	raw, pub, digest := golden(t)
	signed, err := SignPlan(syntheticOwner(), network, digest, expiry)
	if err != nil || !bytes.Equal(raw, signed) {
		t.Fatalf("COSE mismatch: %v", err)
	}
	if err := VerifyPlan(raw, pub, network, digest, expiry.Add(-time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPlan(raw, pub, network, digest, expiry); !errors.Is(err, ErrExpired) {
		t.Fatal("expiry is exclusive")
	}
	if err := VerifyPlan(raw, pub, network, digest, expiry.Add(-MaxPlanLifetime)); err != nil {
		t.Fatal("exact remaining lifetime rejected", err)
	}
	if err := VerifyPlan(raw, pub, network, digest, expiry.Add(-MaxPlanLifetime-time.Second)); !errors.Is(err, ErrAuthorization) {
		t.Fatal("excessive remaining lifetime accepted", err)
	}
	if err := VerifyPlan(raw, pub, "fixture-2", digest, epoch); !errors.Is(err, ErrAuthorization) {
		t.Fatal("cross-network replay")
	}
	if err := VerifyPlan(raw, pub, network, sha256.Sum256(nil), epoch); !errors.Is(err, ErrAuthorization) {
		t.Fatal("digest mismatch")
	}
	for _, key := range []ed25519.PublicKey{nil, pub[1:], bytes.Repeat([]byte{7}, 32)} {
		if err := VerifyPlan(raw, key, network, digest, epoch); !errors.Is(err, ErrAuthorization) {
			t.Fatal("wrong issuer")
		}
	}
	for _, id := range []string{"", "a\x00b", "abc/", strings.Repeat("x", 65)} {
		if _, err := SignPlan(syntheticOwner(), id, digest, expiry); err == nil {
			t.Fatal("bad network")
		}
	}
	if _, err := SignPlan(ed25519.PrivateKey(nil), network, digest, expiry); err == nil {
		t.Fatal("missing key")
	}
}

func TestCanonicalRejectsOutOfProfileValues(t *testing.T) {
	for _, bad := range []any{
		0.0, []any{map[int]any{1: float32(1)}}, map[string]int{"1": 1},
		cbor.Tag{Number: 24, Content: []byte{1}}, cbor.RawMessage{0xc1, 0x00},
		cbor.RawMessage{0x9f, 0xff}, cbor.RawMessage{0x18, 0x00},
		cbor.RawMessage{0xa2, 1, 1, 1, 2}, cbor.RawMessage{0xa2, 2, 1, 1, 2},
		cbor.RawMessage{0x61, 0xff}, make([]byte, MaxRecordBytes+1), make([]int, 4097),
	} {
		if _, err := Canonical(bad); !errors.Is(err, ErrEncoding) {
			t.Fatalf("accepted %T", bad)
		}
	}
}

func TestRejectMalformedEnvelopes(t *testing.T) {
	raw, pub, digest := golden(t)
	// Reject the tagged form, duplicate or unprotected algorithm, non-minimal
	// array length, detached payload, wrong algorithm and trailing data.
	for _, bad := range [][]byte{
		append([]byte{0xd2}, raw...), append([]byte{0x98, 4}, raw[1:]...),
		bytes.Replace(raw, []byte{0xa0}, []byte{0xa1, 0x01, 0x32}, 1),
		bytes.Replace(raw, []byte{0xa1, 1, 0x32}, []byte{0xa1, 1, 0x27}, 1),
		bytes.Join([][]byte{raw[:6], {0xf6}, raw[len(raw)-66:]}, nil),
		append(bytes.Clone(raw), 0), make([]byte, MaxRecordBytes+1),
	} {
		if err := VerifyPlan(bad, pub, network, digest, epoch); !errors.Is(err, ErrEncoding) {
			t.Fatalf("invalid envelope: %v", err)
		}
	}
	for n := range raw {
		if VerifyPlan(raw[:n], pub, network, digest, epoch) == nil {
			t.Fatal("accepted truncation")
		}
		corrupt := bytes.Clone(raw)
		corrupt[n] ^= 1
		if VerifyPlan(corrupt, pub, network, digest, epoch) == nil {
			t.Fatalf("accepted mutation %d", n)
		}
	}
}

func TestSignedButInvalidPayload(t *testing.T) {
	raw, pub, digest := golden(t)
	var envelope sign1
	if !exact(raw, &envelope) {
		t.Fatal("invalid fixture")
	}
	p := envelope.Payload
	for _, invalid := range [][]byte{
		bytes.Replace(p, []byte(planDomain), []byte("bunker/peer-authorization"), 1),
		bytes.Replace(p, []byte{2, 1, 3}, []byte{2, 2, 3}, 1),
		bytes.Replace(p, []byte{2, 1, 3}, []byte{2, 0x18, 1, 3}, 1),
		bytes.Join([][]byte{{0xa7}, p[1:], {7, 1}}, nil),
		bytes.Join([][]byte{{0xa7}, p[1:], {6, 1}}, nil),
		bytes.Join([][]byte{{0xa5}, p[1 : len(p)-6]}, nil),
	} {
		input, err := signatureInput(invalid)
		if err != nil {
			t.Fatal(err)
		}
		envelope.Payload = invalid
		envelope.Signature = ed25519.Sign(syntheticOwner(), input)
		signed, err := Canonical(envelope)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyPlan(signed, pub, network, digest, epoch); err == nil {
			t.Fatal("accepted invalid signed payload")
		}
	}
}
