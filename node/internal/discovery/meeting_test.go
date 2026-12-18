//go:build darwin || linux

package discovery

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"

	"bunker.local/node/internal/records"
)

func meeting(t *testing.T, issuer ed25519.PublicKey, generation uint64, points int) Meeting {
	t.Helper()
	m := Meeting{Network: "mesh", Issuer: [32]byte(issuer), Generation: generation}
	for i := range points {
		pub, _ := synthetic(t)
		m.Points = append(m.Points, Point{Public: [32]byte(pub), Addrs: []string{
			fmt.Sprintf("/ip4/203.0.113.%d/udp/4001/quic-v1", 10+i), fmt.Sprintf("/ip4/203.0.113.%d/tcp/4001", 10+i)}})
	}
	return m
}

func signedMeeting(t *testing.T, key ed25519.PrivateKey, m Meeting) []byte {
	t.Helper()
	body, err := m.Payload()
	if err != nil {
		t.Fatal(err)
	}
	return seal(t, key, body)
}

func TestMeetingList(t *testing.T) {
	issuer, key := synthetic(t)
	first := meeting(t, issuer, 1, 3)
	raw := signedMeeting(t, key, first)
	got, err := OpenMeeting(raw, "mesh", issuer)
	if err != nil || len(got.Points) != 3 || got.Generation != 1 {
		t.Fatal("pinned list", err)
	}
	contacts := got.Contacts()
	if len(contacts) != 3 || !bytes.Equal(contacts[0].PublicKey, first.Points[0].Public[:]) ||
		contacts[2].Addrs[1] != "/ip4/203.0.113.12/tcp/4001" {
		t.Fatal("contacts", contacts)
	}

	full := signedMeeting(t, key, meeting(t, issuer, 1, maxPoints))
	if m, err := OpenMeeting(full, "mesh", issuer); err != nil || len(m.Points) != maxPoints || len(full) > maxMeetingBytes {
		t.Fatal("the longest list does not fit", len(full), err)
	}

	// Another issuer, another network, a changed byte and an oversized record.
	other, otherKey := synthetic(t)
	if _, err := OpenMeeting(raw, "mesh", other); !errors.Is(err, ErrMeeting) {
		t.Fatal("list from an issuer that was not pinned", err)
	}
	forged := first
	forged.Issuer = [32]byte(issuer)
	if _, err := OpenMeeting(signedMeeting(t, otherKey, forged), "mesh", issuer); !errors.Is(err, ErrMeeting) {
		t.Fatal("list that names the pinned issuer but another key signed", err)
	}
	if _, err := OpenMeeting(raw, "research", issuer); !errors.Is(err, ErrMeeting) {
		t.Fatal("list for another network", err)
	}
	changed := bytes.Clone(raw)
	changed[len(changed)/2] ^= 1
	if _, err := OpenMeeting(changed, "mesh", issuer); !errors.Is(err, ErrMeeting) {
		t.Fatal("changed list", err)
	}
	for _, bad := range [][]byte{nil, {}, make([]byte, maxMeetingBytes+1)} {
		if _, err := OpenMeeting(bad, "mesh", issuer); !errors.Is(err, ErrMeeting) {
			t.Fatal("empty or oversized list", err)
		}
	}

	// A body the signer must not produce, and a verifier must not accept
	// even when the pinned key signed it.
	for name, change := range map[string]func(*Meeting){
		"two points":     func(m *Meeting) { m.Points = m.Points[:2] },
		"nine points":    func(m *Meeting) { m.Points = meeting(t, issuer, 1, 9).Points },
		"no generation":  func(m *Meeting) { m.Generation = 0 },
		"repeated point": func(m *Meeting) { m.Points[2].Public = m.Points[0].Public },
		"shared address": func(m *Meeting) { m.Points[2].Addrs = []string{m.Points[0].Addrs[1]} },
		"issuer listed":  func(m *Meeting) { m.Points[1].Public = [32]byte(issuer) },
		"no address":     func(m *Meeting) { m.Points[1].Addrs = nil },
		"wildcard":       func(m *Meeting) { m.Points[1].Addrs = []string{"/ip4/0.0.0.0/tcp/4001"} },
		"name":           func(m *Meeting) { m.Points[1].Addrs = []string{"/dns4/example.com/tcp/4001"} },
		"relayed":        func(m *Meeting) { m.Points[1].Addrs = []string{"/ip4/203.0.113.9/tcp/4001/p2p-circuit"} },
		"port zero":      func(m *Meeting) { m.Points[1].Addrs = []string{"/ip4/203.0.113.9/tcp/0"} },
		"bad network":    func(m *Meeting) { m.Network = "no network" },
	} {
		m := meeting(t, issuer, 1, 3)
		change(&m)
		if _, err := m.Payload(); !errors.Is(err, ErrMeeting) {
			t.Fatal("signer accepted", name)
		}
		body, err := records.Canonical(meetingRecord{meetingDomain, 1, m})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenMeeting(seal(t, key, body), m.Network, issuer); !errors.Is(err, ErrMeeting) {
			t.Fatal("verifier accepted", name)
		}
	}
	for name, record := range map[string]meetingRecord{
		"another domain": {invitationDomain, 1, first},
		"another major":  {meetingDomain, 2, first},
	} {
		body, err := records.Canonical(record)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenMeeting(seal(t, key, body), "mesh", issuer); !errors.Is(err, ErrMeeting) {
			t.Fatal("verifier accepted", name)
		}
	}
}

func TestAdoptMeeting(t *testing.T) {
	issuer, key := synthetic(t)
	one := signedMeeting(t, key, meeting(t, issuer, 1, 3))
	two := signedMeeting(t, key, meeting(t, issuer, 2, 4))
	keep, m, err := AdoptMeeting(nil, one, "mesh", issuer)
	if err != nil || !bytes.Equal(keep, one) || m.Generation != 1 {
		t.Fatal("first list", err)
	}
	if keep, m, err = AdoptMeeting(one, one, "mesh", issuer); err != nil || !bytes.Equal(keep, one) || m.Generation != 1 {
		t.Fatal("the same list again", err)
	}
	if keep, m, err = AdoptMeeting(one, two, "mesh", issuer); err != nil || !bytes.Equal(keep, two) || len(m.Points) != 4 {
		t.Fatal("newer list", err)
	}
	// An older list, and a different list under the generation already kept.
	if _, _, err := AdoptMeeting(two, one, "mesh", issuer); !errors.Is(err, ErrMeetingStale) {
		t.Fatal("went back to an older list", err)
	}
	rival := signedMeeting(t, key, meeting(t, issuer, 2, 3))
	if _, _, err := AdoptMeeting(two, rival, "mesh", issuer); !errors.Is(err, ErrMeetingStale) {
		t.Fatal("swapped the list under one generation", err)
	}
	// A kept list that no longer verifies is not a reason to trust the offer.
	broken := bytes.Clone(one)
	broken[len(broken)-1] ^= 1
	if _, _, err := AdoptMeeting(broken, two, "mesh", issuer); !errors.Is(err, ErrMeeting) {
		t.Fatal("changed kept list", err)
	}
	if _, _, err := AdoptMeeting(one, broken, "mesh", issuer); !errors.Is(err, ErrMeeting) {
		t.Fatal("changed offer", err)
	}
}

// A list of hosting nodes and a list of meeting points are signed under
// different names, so one key can sign both and neither is taken for the
// other.
func TestNodeListIsNotAMeetingList(t *testing.T) {
	issuer, key := synthetic(t)
	m := meeting(t, issuer, 1, 4)
	body, err := m.NodesPayload()
	if err != nil {
		t.Fatal(err)
	}
	nodes, points := seal(t, key, body), signedMeeting(t, key, m)
	if got, err := open(nodesKind, nodes, "mesh", issuer); err != nil || len(got.Points) != 4 {
		t.Fatal("node list", err)
	}
	if _, err := OpenMeeting(nodes, "mesh", issuer); !errors.Is(err, ErrMeeting) {
		t.Fatal("a node list was taken for meeting points", err)
	}
	if _, err := open(nodesKind, points, "mesh", issuer); !errors.Is(err, ErrMeeting) {
		t.Fatal("meeting points were taken for a node list", err)
	}
	// Sixteen nodes at most, where a meeting list stops at its own limit.
	long := meeting(t, issuer, 1, nodesKind.max+1)
	if _, err := long.NodesPayload(); !errors.Is(err, ErrMeeting) {
		t.Fatal("a list of seventeen nodes was signed", err)
	}
}
