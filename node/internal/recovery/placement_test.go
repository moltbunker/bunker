package recovery_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"testing"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/recovery"
)

func placementRole(t *testing.T) (policy.Key, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(private) })
	return policy.Key(public), private
}

func sealForPlacement(t *testing.T, key ed25519.PrivateKey, packet []byte) []byte {
	t.Helper()
	signed, err := records.Seal(key, packet)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// Exercise the same opaque signed object that the two providers receive.
// Neither provider has a recipient key or the checkpoint signing key.
func placementObject(t *testing.T, owner, b, c policy.Key, start int64) (recovery.Placement, []byte) {
	t.Helper()
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, sk := placementRole(t)
	audience, _ := placementRole(t)
	requester, _ := placementRole(t)
	a := recovery.Authority{
		Domain: recovery.AuthorityDomain, Version: 1, Network: "test-net", Owner: owner, Audience: audience, Signer: signer,
		Agent: policy.Digest{7}, Stream: policy.Digest{8}, Program: policy.Digest{9}, Release: policy.Digest{10},
		Schema: policy.Digest{11}, Head: policy.Digest{12}, Generation: 1, NotBefore: start, Expires: start + 28800,
		Recipients: [][32]byte{[32]byte(recipient.PublicKey().Bytes())},
	}
	packet, err := a.Payload()
	if err != nil {
		t.Fatal(err)
	}
	pin := recovery.Pin{Revision: 1<<53 + 1, Previous: policy.Digest{17}, Event: policy.Digest{18}, Authority: sha256.Sum256(packet)}
	draft, box, err := a.Encrypt(pin, []byte("synthetic checkpoint input"))
	if err != nil {
		t.Fatal(err)
	}
	object := recovery.Object{Signature: sealForPlacement(t, sk, draft), Ciphertext: box}
	raw, err := object.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	p := recovery.Placement{
		Domain: recovery.PlacementDomain, Version: 1, Network: a.Network, Owner: owner, Requester: requester, ProviderB: b, ProviderC: c,
		LeaseB: policy.Digest{20}, LeaseC: policy.Digest{21}, Stream: a.Stream, Revision: pin.Revision,
		Checkpoint: sha256.Sum256(object.Signature), Digest: sha256.Sum256(raw), Size: uint64(len(raw)), Starts: start, Ends: start + 28800,
	}
	return p, raw
}

func approvePlacement(t *testing.T, p recovery.Placement, sk ed25519.PrivateKey) (recovery.Agreement, []byte) {
	t.Helper()
	packet, err := p.Payload()
	if err != nil {
		t.Fatal(err)
	}
	signed := sealForPlacement(t, sk, packet)
	a, err := p.Accept(signed, p.Starts)
	if err != nil || a.Digest() != sha256.Sum256(packet) || a.Placement() != p {
		t.Fatal("placement round trip", err)
	}
	return a, signed
}

func TestPlacementApproval(t *testing.T) {
	owner, sk := placementRole(t)
	b, bsk := placementRole(t)
	c, _ := placementRole(t)
	p, raw := placementObject(t, owner, b, c, 1800000000)
	a, signed := approvePlacement(t, p, sk)
	if a.Active(p.Starts-1) || !a.Active(p.Starts) || !a.Active(p.Ends-1) || a.Active(p.Ends) {
		t.Fatal("incorrect placement window")
	}
	for _, now := range []int64{p.Starts - 1, p.Ends, math.MaxInt64} {
		if _, err := p.Accept(signed, now); !errors.Is(err, recovery.ErrPlacement) {
			t.Fatal("accepted out of window", now, err)
		}
	}
	packet, err := p.Payload()
	if err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(signed)
	corrupt[len(corrupt)-1] ^= 1
	for _, bad := range [][]byte{nil, packet, corrupt, sealForPlacement(t, bsk, packet), append(bytes.Clone(signed), 0), make([]byte, 1153)} {
		if _, err := p.Accept(bad, p.Starts); !errors.Is(err, recovery.ErrPlacement) {
			t.Fatal("invalid approval", err)
		}
	}
	for name, change := range map[string]func(*recovery.Placement){
		"network":   func(p *recovery.Placement) { p.Network = "other" },
		"requester": func(p *recovery.Placement) { p.Requester, _ = placementRole(t) },
		"providers": func(p *recovery.Placement) { p.ProviderB, p.ProviderC = p.ProviderC, p.ProviderB },
		"leases":    func(p *recovery.Placement) { p.LeaseB, p.LeaseC = p.LeaseC, p.LeaseB },
		"stream":    func(p *recovery.Placement) { p.Stream[5] ^= 1 },
		"revision":  func(p *recovery.Placement) { p.Revision++ },
		"envelope":  func(p *recovery.Placement) { p.Checkpoint[0] ^= 1 },
		"object":    func(p *recovery.Placement) { p.Digest[0] ^= 1 },
		"size":      func(p *recovery.Placement) { p.Size++ },
		"expiry":    func(p *recovery.Placement) { p.Ends-- },
	} {
		other := p
		change(&other)
		if _, err := other.Payload(); err != nil {
			t.Fatal("invalid alternate placement", name)
		}
		if _, err := other.Accept(signed, p.Starts); err == nil {
			t.Fatal("reused approval across", name)
		}
	}
	obj, err := a.Object(raw)
	if err != nil || sha256.Sum256(obj.Signature) != p.Checkpoint {
		t.Fatal("approved object", err)
	}
	encoded, err := obj.MarshalBinary()
	if err != nil || !bytes.Equal(raw, encoded) {
		t.Fatal("object round trip", err)
	}
}

func TestPlacementBounds(t *testing.T) {
	owner, sk := placementRole(t)
	b, _ := placementRole(t)
	c, _ := placementRole(t)
	p, raw := placementObject(t, owner, b, c, 1800000000)
	for i, change := range []func(*recovery.Placement){
		func(p *recovery.Placement) { p.Domain = recovery.AuthorityDomain },
		func(p *recovery.Placement) { p.Version++ },
		func(p *recovery.Placement) { p.Network = "" },
		func(p *recovery.Placement) { p.Requester = p.Owner },
		func(p *recovery.Placement) { p.ProviderC = p.ProviderB },
		func(p *recovery.Placement) { p.ProviderB = p.Requester },
		func(p *recovery.Placement) { p.ProviderC = p.Owner },
		func(p *recovery.Placement) { p.ProviderB = policy.Key{1} },
		func(p *recovery.Placement) { p.LeaseB = p.LeaseC },
		func(p *recovery.Placement) { p.LeaseC = policy.Digest{} },
		func(p *recovery.Placement) { p.Digest = policy.Digest{} },
		func(p *recovery.Placement) { p.Revision = 0 },
		func(p *recovery.Placement) { p.Revision = 1 << 63 },
		func(p *recovery.Placement) { p.Size = 45 },
		func(p *recovery.Placement) { p.Size = recovery.MaxObject + 1 },
		func(p *recovery.Placement) { p.Starts = 0 },
		func(p *recovery.Placement) { p.Ends = p.Starts },
		func(p *recovery.Placement) { p.Ends++ },
	} {
		bad := p
		change(&bad)
		if _, err := bad.Payload(); !errors.Is(err, recovery.ErrPlacement) {
			t.Fatalf("invalid placement %d allowed", i)
		}
	}
	for _, size := range [][2]int{{1, 41}, {recovery.MaxSignature, recovery.MaxCiphertext}} {
		o := recovery.Object{Signature: make([]byte, size[0]), Ciphertext: make([]byte, size[1])}
		data, err := o.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		boundary := p
		boundary.Size, boundary.Checkpoint, boundary.Digest = uint64(len(data)), sha256.Sum256(o.Signature), sha256.Sum256(data)
		a, _ := approvePlacement(t, boundary, sk)
		if _, err := a.Object(data); err != nil {
			t.Fatal("valid size boundary", err)
		}
	}
	// Correct owner-approved outer digest must still leave the inner length
	// and the independent signed checkpoint digest subject to validation.
	for _, n := range []uint32{0, math.MaxUint32, recovery.MaxSignature + 1, uint32(len(raw) - 4 - 40), 1} {
		malformed := bytes.Clone(raw)
		binary.BigEndian.PutUint32(malformed[:4], n)
		mismatch := p
		mismatch.Digest = sha256.Sum256(malformed)
		agreement, _ := approvePlacement(t, mismatch, sk)
		if _, err := agreement.Object(malformed); err == nil {
			t.Fatal("invalid inner framing", n)
		}
	}
}

func TestPlacementReceipts(t *testing.T) {
	owner, sk := placementRole(t)
	b, bsk := placementRole(t)
	c, csk := placementRole(t)
	p, raw := placementObject(t, owner, b, c, 1800000000)
	a, approval := approvePlacement(t, p, sk)
	for _, slot := range []uint8{0, 1, 4, 255} {
		if _, err := a.Hold(slot); err == nil {
			t.Fatal("unapproved slot", slot)
		}
	}
	hb, err := a.Hold(2)
	if err != nil {
		t.Fatal(err)
	}
	hc, err := a.Hold(3)
	if err != nil {
		t.Fatal(err)
	}
	if hb.ID() == hc.ID() || hb.ID() == (policy.Digest{}) || hc.ID() == (policy.Digest{}) || hb.Provider() != b || hc.Provider() != c || hb.Lease() != p.LeaseB || hc.Lease() != p.LeaseC {
		t.Fatal("ambiguous storage assignments")
	}
	challenge := policy.Digest{34}
	issued := p.Starts + 7
	data, err := hb.ReceiptPayload(challenge, raw, issued)
	if err != nil {
		t.Fatal(err)
	}
	prefix := append([]byte("bunker/backup-readback/v1\x00"), challenge[:]...)
	readback := sha256.Sum256(append(prefix, raw...))
	fields := map[int]any{
		1: "bunker/backup-retention", 2: 1, 3: p.Network, 4: a.Digest(), 5: 2, 6: b, 7: p.Requester, 8: p.LeaseB,
		9: p.Checkpoint, 10: p.Digest, 11: p.Size, 12: p.Ends, 13: challenge, 14: readback, 15: issued,
	}
	expected, err := records.Canonical(fields)
	if err != nil || !bytes.Equal(data, expected) {
		t.Fatal("unexpected signed retention fields", err)
	}
	receipt := sealForPlacement(t, bsk, data)
	if err := hb.VerifyReceipt(challenge, raw, receipt, p.Starts, p.Starts+recovery.MaxClaimAge); err != nil {
		t.Fatal(err)
	}
	other, err := hc.ReceiptPayload(challenge, raw, issued)
	if err != nil {
		t.Fatal(err)
	}
	cReceipt := sealForPlacement(t, csk, other)
	if err := hc.VerifyReceipt(challenge, raw, cReceipt, issued, issued); err != nil {
		t.Fatal(err)
	}
	if hc.VerifyReceipt(challenge, raw, receipt, issued, issued) == nil {
		t.Fatal("one provider counted twice")
	}
	forged := bytes.Clone(receipt)
	forged[len(forged)-1] ^= 1
	for _, sig := range [][]byte{nil, approval, forged, sealForPlacement(t, csk, data), sealForPlacement(t, bsk, other), cReceipt, make([]byte, recovery.MaxReceipt+1)} {
		if hb.VerifyReceipt(challenge, raw, sig, issued, issued) == nil {
			t.Fatal("accepted incorrect receipt")
		}
	}
	for index, value := range map[int]any{1: "bunker/paper-retention", 4: p.Digest, 5: 3, 8: p.LeaseC, 10: p.Checkpoint, 11: p.Size - 1, 12: p.Ends + 1, 14: p.Digest, 16: 0} {
		saved, exists := fields[index]
		fields[index] = value
		packet, err := records.Canonical(fields)
		if err != nil {
			t.Fatal(err)
		}
		if hb.VerifyReceipt(challenge, raw, sealForPlacement(t, bsk, packet), issued, issued) == nil {
			t.Fatal("accepted altered field", index)
		}
		if exists {
			fields[index] = saved
		} else {
			delete(fields, index)
		}
	}
	for _, window := range [][2]int64{{p.Starts - 1, issued}, {issued + 1, issued + 2}, {issued - 2, issued - 1}, {issued, issued - 1}, {issued, issued + recovery.MaxClaimAge + 1}, {issued, p.Ends}} {
		if hb.VerifyReceipt(challenge, raw, receipt, window[0], window[1]) == nil {
			t.Fatal("accepted stale claim", window)
		}
	}
	changed := bytes.Clone(raw)
	changed[len(changed)-1] ^= 1
	for _, bad := range [][]byte{changed, raw[:len(raw)-1], append(bytes.Clone(raw), 0)} {
		if _, err := hb.ReceiptPayload(challenge, bad, issued); err == nil || hb.VerifyReceipt(challenge, bad, receipt, issued, issued) == nil {
			t.Fatal("changed stored bytes")
		}
	}
	if _, err := hb.ReceiptPayload(policy.Digest{}, raw, issued); err == nil {
		t.Fatal("zero challenge")
	}
	if _, err := hb.ReceiptPayload(challenge, raw, p.Ends); err == nil {
		t.Fatal("expired hold")
	}
	challenge[1] ^= 1
	if hb.VerifyReceipt(challenge, raw, receipt, issued, issued) == nil {
		t.Fatal("receipt replay across challenges")
	}
}
