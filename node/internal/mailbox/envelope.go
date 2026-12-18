package mailbox

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"regexp"

	"bunker.local/node/internal/policy"
	"bunker.local/node/internal/records"
	"bunker.local/node/internal/storage"
)

const (
	requestDomain  = "bunker/inbox/submission"
	confirmDomain  = "bunker/inbox/confirmation"
	queueDomain    = "bunker/inbox/retained"
	responseDomain = "bunker/inbox/outgoing"
)

var messageID = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")

func (c *clock) active(s Slot) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.source.Now().Unix()
	if now < c.last {
		return 0, ErrInactive
	}
	c.last = now
	if now < s.Starts || now >= s.Ends {
		return 0, ErrInactive
	}
	return now, nil
}

func distinct(keys ...policy.Key) bool {
	seen := make(map[policy.Key]bool, len(keys))
	for _, key := range keys {
		if seen[key] || !records.ValidIssuer(key[:]) {
			return false
		}
		seen[key] = true
	}
	return true
}

func (s Slot) valid() bool {
	return records.ValidNetwork(s.Network) && s.Token != ([32]byte{}) && s.Starts > 0 && s.Ends > s.Starts &&
		s.Ends <= 253402300799 && distinct(s.Uploader, s.Collector, s.Providers[0], s.Providers[1])
}

func (c Channel) valid() bool {
	s := c.Slot
	if !s.valid() || c.Agent == (policy.Digest{}) || !distinct(s.Uploader, s.Collector, s.Providers[0], s.Providers[1], c.Sender, c.Owner, c.Recipient) ||
		c.RecipientBox == c.ReturnBox {
		return false
	}
	for _, box := range [][32]byte{c.RecipientBox, c.ReturnBox} {
		if box == ([32]byte{}) || box[31]&128 != 0 {
			return false
		}
		for _, k := range []policy.Key{s.Uploader, s.Collector, s.Providers[0], s.Providers[1], c.Sender, c.Owner, c.Recipient} {
			if box == [32]byte(k) {
				return false
			}
		}
	}
	return true
}

func (m message) valid(c Channel) bool {
	return m.Domain == requestDomain && m.Version == 1 && m.Channel == c && messageID.MatchString(m.ID) &&
		m.Expires > c.Slot.Starts && m.Expires <= c.Slot.Ends && m.Digest != (policy.Digest{})
}

func matchesKey(signer crypto.Signer, pin policy.Key) bool {
	if signer == nil {
		return false
	}
	if k, ok := signer.(ed25519.PrivateKey); ok && len(k) != ed25519.PrivateKeySize {
		return false
	}
	key, ok := signer.Public().(ed25519.PublicKey)
	return ok && bytes.Equal(key, pin[:])
}

func newEndpoint(c Channel, db *storage.Store, signer crypto.Signer, box *ecdh.PrivateKey, source policy.Clock, owner bool) (*endpoint, error) {
	pin, recipient := c.Sender, c.ReturnBox
	if owner {
		pin, recipient = c.Owner, c.RecipientBox
	}
	if !c.valid() || db == nil || source == nil || !matchesKey(signer, pin) || box == nil || box.Curve() != ecdh.X25519() ||
		!bytes.Equal(box.PublicKey().Bytes(), recipient[:]) {
		return nil, ErrDenied
	}
	// Validate the remote box at enrollment, including low-order points.
	// An invalid return key must fail before an irreversible owner commit.
	remote := c.RecipientBox
	if owner {
		remote = c.ReturnBox
	}
	pub, err := ecdh.X25519().NewPublicKey(remote[:])
	if err != nil {
		return nil, ErrDenied
	}
	probe, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, ErrDenied
	}
	shared, err := probe.ECDH(pub)
	clear(shared)
	if err != nil {
		return nil, ErrDenied
	}
	return &endpoint{channel: c, db: db, signer: signer, box: box, clock: &clock{source: source}}, nil
}

func info(domain string, s Slot) []byte {
	return append([]byte(domain+"/v1\x00"+s.Network+"\x00"), s.Token[:]...)
}

func (e *endpoint) seal(domain string, key [32]byte, record any) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(key[:])
	if err != nil {
		return nil, ErrDenied
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, ErrDenied
	}
	raw, err := records.Canonical(record)
	if err != nil {
		return nil, ErrEnvelope
	}
	defer clear(raw)
	signed, err := records.Seal(e.signer, raw)
	if err != nil {
		return nil, ErrDenied
	}
	defer clear(signed)
	data, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info(domain, e.channel.Slot), signed)
	if err != nil {
		return nil, ErrEnvelope
	}
	return data, nil
}

// Verify before decoding into an operation-specific closed CBOR schema.
// Never propagate a diagnostic containing plaintext, private IDs or a key.
func open[T any](e *endpoint, domain string, issuer policy.Key, data []byte) (T, error) {
	var zero T
	limit := 32768
	if domain == confirmDomain || domain == responseDomain {
		limit = 4096
	}
	if len(data) < 64 || len(data) > limit {
		return zero, ErrEnvelope
	}
	sk, err := hpke.NewDHKEMPrivateKey(e.box)
	if err != nil {
		return zero, ErrDenied
	}
	signed, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info(domain, e.channel.Slot), data)
	if err != nil {
		return zero, ErrEnvelope
	}
	defer clear(signed)
	result, err := records.OpenTyped[T](signed, issuer[:])
	if err != nil {
		return zero, ErrEnvelope
	}
	return result, nil
}

func (e *endpoint) readSaved(raw []byte, owner bool) (saved, error) {
	domain, pin := queueDomain, e.channel.Sender
	if owner {
		domain, pin = responseDomain, e.channel.Owner
	}
	r, err := open[saved](e, domain, pin, raw)
	if err != nil || r.Domain != domain || r.Version != 1 || !r.Message.valid(e.channel) ||
		owner != (r.Revision > 0) || len(r.Wire) < 64 || owner && len(r.Wire) > 4096 {
		return saved{}, ErrEnvelope
	}
	return r, nil
}

func (e *endpoint) request(data []byte) (submission, error) {
	s, err := open[submission](e, requestDomain, e.channel.Sender, data)
	if err != nil || !s.Message.valid(e.channel) || len(s.Body) == 0 || len(s.Body) > MaxBody || sha256.Sum256(s.Body) != s.Message.Digest {
		clear(s.Body)
		return submission{}, ErrEnvelope
	}
	return s, nil
}
