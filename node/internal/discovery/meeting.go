//go:build darwin || linux

package discovery

import (
	"bytes"
	"crypto/ed25519"
	"errors"

	"bunker.local/node/internal/p2p"
	"bunker.local/node/internal/p2p/loopback"
	"bunker.local/node/internal/records"
)

const (
	meetingDomain   = "bunker/meeting-points"
	maxMeetingBytes = 2048
	// A node needs more than one or two ways in, and a list it can read in
	// one bounded record.
	minPoints = 3
	maxPoints = 8
	// A list of the nodes that host clones for other computers is the same
	// record under its own name. A deploying computer pins every node on
	// it, so it is no longer than the peers one host admits.
	nodesDomain = "bunker/hosting-nodes"
	maxNodes    = 16
)

// kind tells a meeting point list from a list of hosting nodes. A record
// signed as one is never read as the other.
type kind struct {
	domain   string
	min, max int
}

var (
	meetingKind = kind{meetingDomain, minPoints, maxPoints}
	nodesKind   = kind{nodesDomain, 1, maxNodes}
)

var (
	ErrMeeting      = errors.New("invalid or untrusted meeting point list")
	ErrMeetingStale = errors.New("older or conflicting meeting point list")
)

// Point is a public computer that nodes can find each other through. Being
// listed lets it relay and introduce. It can sign for nobody.
type Point struct {
	Public [32]byte `cbor:"1,keyasint"`
	Addrs  []string `cbor:"2,keyasint"`
}

// Meeting is the exact body signed by the separately pinned list issuer. It
// has no expiry: a node that misses updates keeps the last list it trusted.
// A later generation replaces it, never an earlier one.
type Meeting struct {
	Network    string   `cbor:"1,keyasint"`
	Issuer     [32]byte `cbor:"2,keyasint"`
	Generation uint64   `cbor:"3,keyasint"`
	Points     []Point  `cbor:"4,keyasint"`
}

type meetingRecord struct {
	Domain string  `cbor:"1,keyasint"`
	Major  uint64  `cbor:"2,keyasint"`
	Body   Meeting `cbor:"3,keyasint"`
}

func (m Meeting) valid(k kind) bool {
	if !records.ValidNetwork(m.Network) || !records.ValidIssuer(m.Issuer[:]) || m.Generation == 0 ||
		len(m.Points) < k.min || len(m.Points) > k.max {
		return false
	}
	seen := make(map[[32]byte]bool, len(m.Points))
	where := make(map[string]bool)
	for _, p := range m.Points {
		if !records.ValidIssuer(p.Public[:]) || p.Public == m.Issuer || seen[p.Public] {
			return false
		}
		seen[p.Public] = true
		// One address can't stand for two points, or the list is shorter
		// than it reads.
		if _, err := loopback.Network.Parse(p.Addrs, false); err != nil {
			return false
		}
		for _, a := range p.Addrs {
			if where[a] {
				return false
			}
			where[a] = true
		}
	}
	return true
}

// Payload constructs deterministic bytes for the list signer.
func (m Meeting) Payload() ([]byte, error) {
	return m.payload(meetingKind)
}

// NodesPayload is Payload for a list of hosting nodes. Each point is one
// computer: the issuer never lists two nodes that share a machine.
func (m Meeting) NodesPayload() ([]byte, error) {
	return m.payload(nodesKind)
}

func (m Meeting) payload(k kind) ([]byte, error) {
	if !m.valid(k) {
		return nil, ErrMeeting
	}
	return records.Canonical(meetingRecord{k.domain, 1, m})
}

// OpenMeeting accepts a list only from the pinned issuer and for this network.
func OpenMeeting(raw []byte, network string, issuer ed25519.PublicKey) (Meeting, error) {
	return open(meetingKind, raw, network, issuer)
}

func open(k kind, raw []byte, network string, issuer ed25519.PublicKey) (Meeting, error) {
	if len(raw) == 0 || len(raw) > maxMeetingBytes || !records.ValidNetwork(network) || !records.ValidIssuer(issuer) {
		return Meeting{}, ErrMeeting
	}
	r, err := records.OpenTyped[meetingRecord](bytes.Clone(raw), issuer)
	m := r.Body
	if err != nil || r.Domain != k.domain || r.Major != 1 || m.Issuer != [32]byte(issuer) ||
		m.Network != network || !m.valid(k) {
		return Meeting{}, ErrMeeting
	}
	return m, nil
}

// AdoptMeeting chooses between the list a node kept and one it is offered.
// It returns the signed bytes to keep. The kept list is checked again, so a
// changed file is refused instead of trusted. An offer of the same
// generation must be the same list byte for byte.
func AdoptMeeting(kept, offered []byte, network string, issuer ed25519.PublicKey) ([]byte, Meeting, error) {
	return adopt(meetingKind, kept, offered, network, issuer)
}

func adopt(k kind, kept, offered []byte, network string, issuer ed25519.PublicKey) ([]byte, Meeting, error) {
	next, err := open(k, offered, network, issuer)
	if err != nil {
		return nil, Meeting{}, err
	}
	if len(kept) == 0 {
		return bytes.Clone(offered), next, nil
	}
	current, err := open(k, kept, network, issuer)
	if err != nil {
		return nil, Meeting{}, err
	}
	switch {
	case next.Generation > current.Generation:
		return bytes.Clone(offered), next, nil
	case next.Generation == current.Generation && bytes.Equal(kept, offered):
		return bytes.Clone(kept), current, nil
	}
	return nil, Meeting{}, ErrMeetingStale
}

// Contacts lists the points in signed order. The caller still decides which
// of them to pin and dial.
func (m Meeting) Contacts() []p2p.Contact {
	out := make([]p2p.Contact, 0, len(m.Points))
	for _, p := range m.Points {
		out = append(out, p2p.Contact{PublicKey: bytes.Clone(p.Public[:]), Addrs: append([]string(nil), p.Addrs...)})
	}
	return out
}
