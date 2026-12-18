package records

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"time"
)

const planDomain = "bunker/plan-authorization"
const major = 1
const MaxPlanLifetime = time.Hour

// SignPlan is for an authorized owner signer. The node only verifies.
func SignPlan(signer crypto.Signer, network string, digest [sha256.Size]byte, expires time.Time) ([]byte, error) {
	key, err := issuerOf(signer)
	if err != nil || !ValidNetwork(network) || expires.Unix() <= 0 {
		return nil, ErrAuthorization
	}
	payload, err := Canonical(planAuthorization{Domain: planDomain, Major: major, Network: network, Issuer: [ed25519.PublicKeySize]byte(key), Digest: digest, Expires: expires.Unix()})
	if err != nil {
		return nil, err
	}
	return Seal(signer, payload)
}

// VerifyPlan requires a separately pinned owner key and expected deployment
// scope. Live revocation, generation and one-time use belong to the authority.
func VerifyPlan(raw []byte, issuer ed25519.PublicKey, network string, digest [sha256.Size]byte, now time.Time) error {
	_, err := PlanExpiry(raw, issuer, network, digest, now)
	return err
}

// PlanExpiry returns the exclusive timestamp only after complete validation.
func PlanExpiry(raw []byte, issuer ed25519.PublicKey, network string, digest [sha256.Size]byte, now time.Time) (int64, error) {
	if !ValidNetwork(network) || now.Unix() <= 0 {
		return 0, ErrAuthorization
	}
	payload, err := openSigned(raw, issuer)
	if err != nil {
		return 0, err
	}
	var auth planAuthorization
	if !exact(payload, &auth) {
		return 0, ErrEncoding
	}
	if auth.Domain != planDomain || auth.Major != major || auth.Network != network || auth.Issuer != [ed25519.PublicKeySize]byte(issuer) || auth.Digest != digest || auth.Expires <= 0 {
		return 0, ErrAuthorization
	}
	if now.Unix() >= auth.Expires {
		return 0, ErrExpired
	}
	// v1 signs expiry only. This caps remaining validity at verification.
	if auth.Expires-now.Unix() > int64(MaxPlanLifetime/time.Second) {
		return 0, ErrAuthorization
	}
	return auth.Expires, nil
}
