// Package identity verifies an owner's explicitly pinned authorization. The
// daemon has no owner key, vault credentials or generic signing channel.
package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"bunker.local/node/internal/manifest"
	"bunker.local/node/internal/records"
)

func DecodeApproval(text []byte) ([]byte, error) {
	text = bytes.TrimSuffix(text, []byte{'\n'})
	if len(text) == 0 || len(text) > 2*records.MaxRecordBytes {
		return nil, records.ErrEncoding
	}
	raw, err := hex.DecodeString(string(text))
	if err != nil || hex.EncodeToString(raw) != string(text) {
		return nil, records.ErrEncoding
	}
	return raw, nil
}

var ErrUnpinned = errors.New("owner authority unavailable")

type Owner struct {
	network string
	pin     [ed25519.PublicKeySize]byte
}

// PinOwner consumes a public key provisioned by a trusted operator. An
// authorization delivered alongside a key is never a source of trust.
func PinOwner(network, publicHex string) (Owner, error) {
	var o Owner
	if !records.ValidNetwork(network) || len(publicHex) != 2*ed25519.PublicKeySize {
		return o, ErrUnpinned
	}
	pub, err := hex.DecodeString(publicHex)
	if err != nil || publicHex != hex.EncodeToString(pub) || !records.ValidIssuer(pub) {
		return o, ErrUnpinned
	}
	o.network = network
	copy(o.pin[:], pub)
	return o, nil
}

// Matches compares an independently verified release issuer with this
// operator's trust anchor. A zero Owner never matches.
func (o Owner) Matches(network string, pub [ed25519.PublicKeySize]byte) bool {
	return o.MatchesNetwork(network) && o.pin == pub
}

func (o Owner) MatchesNetwork(network string) bool {
	return o.network != "" && o.network == network
}

func (o Owner) VerifyPlan(ctx context.Context, plan manifest.Plan, authorization []byte, now time.Time) ([sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if o.network == "" {
		return empty, ErrUnpinned
	}
	if !o.MatchesNetwork(plan.Network.Alias) {
		return empty, records.ErrAuthorization
	}
	raw, err := plan.Canonical()
	if err != nil {
		return empty, err
	}
	digest := sha256.Sum256(raw)
	if err := records.VerifyPlan(authorization, o.pin[:], o.network, digest, now); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	return digest, nil
}

// PlanExpiry verifies a digest computed by the daemon. The caller must also
// check MatchesNetwork against the manifest that produced that digest.
func (o Owner) PlanExpiry(raw []byte, digest [sha256.Size]byte, now time.Time) (int64, error) {
	if o.network == "" {
		return 0, ErrUnpinned
	}
	return records.PlanExpiry(raw, o.pin[:], o.network, digest, now)
}
