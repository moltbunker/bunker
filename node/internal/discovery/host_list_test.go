//go:build darwin || linux

package discovery

import (
	"bytes"
	"crypto/ed25519"
	"reflect"
	"testing"

	"bunker.local/node/internal/records"
)

func TestDetachedHostList(t *testing.T) {
	issuer, key := synthetic(t)
	m := meeting(t, issuer, 19, maxNodes)
	request, err := m.NodesSigningInput()
	if err != nil {
		t.Fatal(err)
	}
	review, err := InspectNodesRequest(request, m.Network, issuer)
	if err != nil || !reflect.DeepEqual(review, m) {
		t.Fatal("review changed the message", err)
	}
	sig := ed25519.Sign(key, request)
	got, err := review.SealNodes(sig)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := m.NodesPayload()
	if err != nil || !bytes.Equal(got, seal(t, key, payload)) {
		t.Fatal("detached and direct records differ")
	}
	opened, err := OpenNodes(got, m.Network, issuer)
	if err != nil || !reflect.DeepEqual(opened, m) {
		t.Fatal("could not verify the signed host list", err)
	}
	for _, invalid := range [][]byte{nil, sig[:63], append(bytes.Clone(sig), 0), ed25519.Sign(key, payload)} {
		if _, err := m.SealNodes(invalid); err == nil {
			t.Fatal("accepted a signature of the wrong size or message")
		}
	}
	m.Generation++
	if _, err := m.SealNodes(sig); err == nil {
		t.Fatal("reused a signature across generations")
	}
}

func TestDetachedHostScope(t *testing.T) {
	issuer, key := synthetic(t)
	other, _ := synthetic(t)
	m := meeting(t, issuer, 1, 4)
	request, err := m.NodesSigningInput()
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(request)
	changed[2] ^= 1
	otherPayload, err := m.Payload()
	if err != nil {
		t.Fatal(err)
	}
	fields, err := records.DecodeUnsigned[[]any](request)
	if err != nil {
		t.Fatal(err)
	}
	fields[3] = otherPayload
	otherDomain, err := records.Canonical(fields)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{nil, changed, otherDomain, append(bytes.Clone(request), 0),
		signedMeeting(t, key, m), make([]byte, MaxHostListBytes+1)} {
		if _, err := InspectNodesRequest(raw, m.Network, issuer); err == nil {
			t.Fatal("accepted a changed or wrongly scoped request")
		}
	}
	if _, err := InspectNodesRequest(request, "other", issuer); err == nil {
		t.Fatal("accepted a different network")
	}
	if _, err := InspectNodesRequest(request, m.Network, other); err == nil {
		t.Fatal("accepted a different issuer")
	}
	if _, err := OpenNodes(request, m.Network, issuer); err == nil {
		t.Fatal("treated an unsigned request as a signed list")
	}
}
