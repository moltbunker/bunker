package manifest

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"bunker.local/node/internal/records"
)

type Preview struct {
	Digest string `json:"plan_sha256"`
	Plan   Plan   `json:"plan"`
}

// Canonical returns exactly the bytes to hash. Recheck programmatically
// constructed values, including list presence and uniqueness.
func (p Plan) Canonical() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return records.Canonical(p)
}

func (p Plan) Preview() (Preview, error) {
	p.Build.RequiredChecks = slices.Clone(p.Build.RequiredChecks)
	p.Network.PublicRoutes = slices.Clone(p.Network.PublicRoutes)
	p.Service.Capabilities = slices.Clone(p.Service.Capabilities)
	p.Author.RequestableEffects = slices.Clone(p.Author.RequestableEffects)
	p.Author.ChangesRequiringNewGrant = slices.Clone(p.Author.ChangesRequiringNewGrant)
	raw, err := p.Canonical()
	if err != nil {
		return Preview{}, err
	}
	sum := sha256.Sum256(raw)
	return Preview{Digest: hex.EncodeToString(sum[:]), Plan: p}, nil
}
