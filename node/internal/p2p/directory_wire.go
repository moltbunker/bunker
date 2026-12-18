//go:build darwin || linux

package p2p

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math"
	"strconv"

	"bunker.local/node/internal/records"
	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
)

const (
	listingReleaseMax    = 8320
	listingActivationMax = 4096
	listingRequestSize   = 7*32 + 8
	listingContactSize   = 32 + 2 + 2
	listingReplySize     = 32 + 2 + 2 + 3*listingContactSize
	// Release envelopes are at most 8320 bytes. A high bit set in their
	// length marks an extra contact after the unchanged v1 header. Old
	// decoders always reject such a length before reading any body.
	standbyFlag uint16 = 1 << 15

	// MaxListingExchange counts the server challenge, request, reply header
	// and largest allowed envelopes. Transport overhead is separate.
	MaxListingExchange        = 32 + listingRequestSize + listingReplySize + listingReleaseMax + listingActivationMax
	MaxStandbyListingExchange = MaxListingExchange + listingContactSize
)

// One challenge, one big-endian request and FIN, then one big-endian
// header, release, activation and FIN. Zero ports denote absent listeners.
// Only the two supported IPv4 loopback transports are representable.
type listingRequest struct {
	Server, Client, Requester, Provider [32]byte
	Key                                 PaperKey
}

type listingContact struct {
	PublicKey [32]byte
	TCP, QUIC uint16
}

type listingHeader struct {
	Binding                     [32]byte
	ReleaseSize, ActivationSize uint16
	Contacts                    [3]listingContact
}

func (key PaperKey) valid() bool {
	return key.Agent != [32]byte{} && key.Release != [32]byte{} && key.Activation != [32]byte{} &&
		key.Release != key.Activation && key.Generation > 0 && key.Generation <= math.MaxInt64
}

func listingBinding(pid protocol.ID, transport string, request []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(string(pid) + "\x00reply\x00" + transport + "\x00"))
	h.Write(request)
	return [32]byte(h.Sum(nil))
}

// Precheck the closed COSE framing and the requested body digest on both
// sides. This is a size and content-address check only. The transport has
// no owner key, and cannot grant authority based on these envelopes.
func listingEnvelope(raw []byte, limit int) []byte {
	var envelope struct {
		_           struct{} `cbor:",toarray"`
		Protected   []byte
		Unprotected struct{}
		Payload     []byte
		Signature   []byte
	}
	if len(raw) == 0 || len(raw) > limit || stageDecoder.Unmarshal(raw, &envelope) != nil ||
		!bytes.Equal(envelope.Protected, []byte{0xa1, 0x01, 0x32}) || len(envelope.Signature) != ed25519.SignatureSize ||
		len(envelope.Payload) == 0 {
		return nil
	}
	canonical, err := records.Canonical(envelope)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil
	}
	return envelope.Payload
}

func (l PaperListing) matches(key PaperKey) bool {
	var version uint64
	switch len(l.Contacts) {
	case 3:
		version = 1
	case 4:
		version = 2
	default:
		return false
	}
	release := listingEnvelope(l.Release, listingReleaseMax)
	if !key.valid() || len(release) == 0 || sha256.Sum256(release) != key.Release {
		return false
	}
	// The activation pin covers only the canonical schedule. A recovered
	// signature may carry fresh launch evidence for the same schedule.
	var approval struct {
		Domain   string          `cbor:"1,keyasint"`
		Version  uint64          `cbor:"2,keyasint"`
		Schedule cbor.RawMessage `cbor:"3,keyasint"`
		Digest   [32]byte        `cbor:"4,keyasint"`
		Evidence [32]byte        `cbor:"5,keyasint"`
	}
	body := listingEnvelope(l.Activation, listingActivationMax)
	if len(body) == 0 || stageDecoder.Unmarshal(body, &approval) != nil ||
		approval.Domain != "bunker/paper-launch-approval" || approval.Version != version || approval.Evidence == [32]byte{} ||
		approval.Digest != key.Activation || len(approval.Schedule) == 0 || approval.Schedule[0]>>5 != 5 ||
		sha256.Sum256(approval.Schedule) != key.Activation {
		return false
	}
	canonical, err := records.Canonical(approval)
	return err == nil && bytes.Equal(canonical, body)
}

func distinctListeners(contacts []listingContact) bool {
	for i, c := range contacts {
		if c.TCP == 0 && c.QUIC == 0 || !records.ValidIssuer(c.PublicKey[:]) {
			return false
		}
		for _, other := range contacts[:i] {
			if c.PublicKey == other.PublicKey || c.TCP != 0 && c.TCP == other.TCP || c.QUIC != 0 && c.QUIC == other.QUIC {
				return false
			}
		}
	}
	return true
}

func encodeListing(key PaperKey, binding [32]byte, l PaperListing) ([]byte, error) {
	header := listingHeader{Binding: binding}
	if !l.matches(key) {
		return nil, ErrDenied
	}
	var entries [4]listingContact
	for i, c := range l.Contacts {
		addrs, err := parseAddresses(c.Addrs, false)
		if err != nil || len(c.PublicKey) != ed25519.PublicKeySize {
			return nil, ErrDenied
		}
		entry := &entries[i]
		entry.PublicKey = [32]byte(c.PublicKey)
		for _, addr := range addrs {
			port := binary.BigEndian.Uint16(addr[1].RawValue())
			if addr[1].Protocol().Code == ma.P_TCP {
				entry.TCP = port
			} else {
				entry.QUIC = port
			}
		}
	}
	if !distinctListeners(entries[:len(l.Contacts)]) {
		return nil, ErrDenied
	}
	copy(header.Contacts[:], entries[:])
	header.ReleaseSize, header.ActivationSize = uint16(len(l.Release)), uint16(len(l.Activation))
	size := listingReplySize
	if len(l.Contacts) == 4 {
		header.ReleaseSize |= standbyFlag
		size += listingContactSize
	}
	frame := make([]byte, listingReplySize, size+len(l.Release)+len(l.Activation))
	if n, err := binary.Encode(frame, binary.BigEndian, header); err != nil || n != len(frame) {
		return nil, ErrDenied
	}
	if header.ReleaseSize&standbyFlag != 0 {
		var err error
		frame, err = binary.Append(frame, binary.BigEndian, entries[3])
		if err != nil || len(frame) != size {
			return nil, ErrDenied
		}
	}
	frame = append(frame, l.Release...)
	return append(frame, l.Activation...), nil
}

func readListing(r io.Reader, key PaperKey, binding [32]byte) (PaperListing, error) {
	var header listingHeader
	if binary.Read(r, binary.BigEndian, &header) != nil || header.Binding != binding {
		return PaperListing{}, ErrDenied
	}
	n := int(header.ReleaseSize &^ standbyFlag)
	if n == 0 || n > listingReleaseMax ||
		header.ActivationSize == 0 || header.ActivationSize > listingActivationMax {
		return PaperListing{}, ErrDenied
	}
	entries := header.Contacts[:]
	if header.ReleaseSize&standbyFlag != 0 {
		var extra listingContact
		if binary.Read(r, binary.BigEndian, &extra) != nil {
			return PaperListing{}, ErrDenied
		}
		entries = append(entries, extra)
	}
	if !distinctListeners(entries) {
		return PaperListing{}, ErrDenied
	}
	// paperBody requires an immediate FIN after both envelopes.
	body, err := paperBody(r, uint32(n)+uint32(header.ActivationSize), listingReleaseMax+listingActivationMax)
	if err != nil {
		return PaperListing{}, ErrDenied
	}
	l := PaperListing{Release: body[:n:n], Activation: body[n:], Contacts: make([]Contact, len(entries))}
	if !l.matches(key) {
		return PaperListing{}, ErrDenied
	}
	for i, entry := range entries {
		c := Contact{PublicKey: bytes.Clone(entry.PublicKey[:])}
		if entry.TCP != 0 {
			c.Addrs = append(c.Addrs, "/ip4/127.0.0.1/tcp/"+strconv.Itoa(int(entry.TCP)))
		}
		if entry.QUIC != 0 {
			c.Addrs = append(c.Addrs, "/ip4/127.0.0.1/udp/"+strconv.Itoa(int(entry.QUIC))+"/quic-v1")
		}
		l.Contacts[i] = c
	}
	return l, nil
}
