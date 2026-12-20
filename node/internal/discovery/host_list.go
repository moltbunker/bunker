//go:build darwin || linux

package discovery

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"errors"
	"io"

	"bunker.local/node/internal/records"
)

// MaxHostListBytes bounds both the signing request and signed node list.
const MaxHostListBytes = maxMeetingBytes

// Let records.Seal construct the precise COSE signing input. During review
// the signer stops there. For assembly, Seal verifies the supplied signature
// against the same input before it emits a record. No private key is needed.
type detachedHostSigner struct {
	issuer    ed25519.PublicKey
	input     []byte
	signature []byte
}

var errHostSignatureNeeded = errors.New("awaiting host list signature")

func (s *detachedHostSigner) Public() crypto.PublicKey { return s.issuer }

func (s *detachedHostSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != 0 {
		return nil, ErrMeeting
	}
	if s.signature == nil {
		s.input = bytes.Clone(message)
		return nil, errHostSignatureNeeded
	}
	return s.signature, nil
}

// NodesSigningInput returns the entire message for an independent Ed25519
// signer, including the COSE context and protected algorithm header.
func (m Meeting) NodesSigningInput() ([]byte, error) {
	payload, err := m.NodesPayload()
	if err != nil {
		return nil, err
	}
	s := &detachedHostSigner{issuer: m.Issuer[:]}
	if _, err := records.Seal(s, payload); !errors.Is(err, errHostSignatureNeeded) ||
		len(s.input) == 0 || len(s.input) > maxMeetingBytes {
		return nil, ErrMeeting
	}
	return s.input, nil
}

// InspectNodesRequest reconstructs the complete unsigned request for review.
// It confers no authority to adopt a list.
func InspectNodesRequest(raw []byte, network string, issuer ed25519.PublicKey) (Meeting, error) {
	if len(raw) > maxMeetingBytes || !records.ValidIssuer(issuer) {
		return Meeting{}, ErrMeeting
	}
	request, err := records.DecodeUnsigned[[]any](raw)
	if err != nil || len(request) != 4 {
		return Meeting{}, ErrMeeting
	}
	payload, _ := request[3].([]byte)
	r, err := records.DecodeUnsigned[meetingRecord](payload)
	if err != nil || r.Body.Network != network || r.Body.Issuer != [32]byte(issuer) {
		return Meeting{}, ErrMeeting
	}
	expected, err := r.Body.NodesSigningInput()
	if err != nil || !bytes.Equal(expected, raw) {
		return Meeting{}, ErrMeeting
	}
	return r.Body, nil
}

// SealNodes assembles a verified list from the reviewed fields and the
// detached signature of NodesSigningInput.
func (m Meeting) SealNodes(signature []byte) ([]byte, error) {
	payload, err := m.NodesPayload()
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, ErrMeeting
	}
	raw, err := records.Seal(&detachedHostSigner{issuer: m.Issuer[:], signature: signature}, payload)
	if err != nil || len(raw) > maxMeetingBytes {
		return nil, ErrMeeting
	}
	return raw, nil
}

// OpenNodes checks a signed host list with the same rules as ProfileNodes,
// without opening a profile or adopting the list.
func OpenNodes(raw []byte, network string, issuer ed25519.PublicKey) (Meeting, error) {
	return open(nodesKind, raw, network, issuer)
}
